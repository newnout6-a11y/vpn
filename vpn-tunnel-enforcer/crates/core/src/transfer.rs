//! Shared, bounded v2 file envelope. No UI paths, network, activation or
//! interpretation of product-specific entries. A preview pins the exact bytes,
//! not a pathname to re-open later. It never implements Debug or Serialize.
use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;

use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};
use zeroize::Zeroizing;

use crate::paths::open_plain_input;

pub const MAX_BYTES: usize = 16 * 1024 * 1024;
pub const VERSION: &str = "2.0";
pub const LISTS: [&str; 7] = [
    "profiles",
    "serverGroups",
    "schedules",
    "splitTunnel",
    "dns",
    "domainRouting",
    "themes",
];
pub const OBJECTS: [&str; 4] = ["rotation", "killSwitch", "notifications", "appSettings"];
// A sparse array of millions of tiny JSON elements should not amplify the
// 16 MiB input into an unbounded tree. Well above the 10,000 domain rules.
const MAX_NODES: usize = 500_000;
const MAX_DEPTH: usize = 48;
const MAX_LIST: usize = 50_000;

pub struct SelectedFile(Zeroizing<Vec<u8>>);

fn invalid() -> AppError {
    AppError::validation(Msg::new("core.transfer.format"))
}
fn large() -> AppError {
    AppError::validation(Msg::new("core.transfer.large"))
}
fn unreadable(_: io::Error) -> AppError {
    AppError::msg(ErrorKind::Internal, Msg::new("core.transfer.read"))
}

impl SelectedFile {
    /// Read from one regular file (including both metadata checks).
    pub fn open(path: &Path, cancelled: impl Fn() -> bool) -> AppResult<Self> {
        if cancelled() {
            return Err(AppError::cancelled());
        }
        let mut file = open_plain_input(path).map_err(unreadable)?;
        let before = file.metadata().map_err(unreadable)?;
        if before.len() > MAX_BYTES as u64 {
            return Err(large());
        }
        let expected = before.len() as usize;
        let mut bytes = Zeroizing::new(vec![0; expected + 1]);
        let mut used = 0;
        while used < bytes.len() {
            if cancelled() {
                return Err(AppError::cancelled());
            }
            let end = bytes.len().min(used + 64 * 1024);
            let n = file.read(&mut bytes[used..end]).map_err(unreadable)?;
            if n == 0 {
                break;
            }
            used += n;
        }
        let after = file.metadata().map_err(unreadable)?;
        if cancelled() {
            return Err(AppError::cancelled());
        }
        if used != expected
            || after.len() != before.len()
            || before.modified().map_err(unreadable)? != after.modified().map_err(unreadable)?
        {
            return Err(AppError::conflict(Msg::new("core.transfer.changed")));
        }
        bytes.truncate(used);
        Ok(Self(bytes))
    }

    /// Do not attach parser details: an offending value can be a key.
    pub fn parse(&self) -> AppResult<Value> {
        parse(&self.0)
    }
}

pub fn parse(bytes: &[u8]) -> AppResult<Value> {
    if bytes.len() > MAX_BYTES {
        return Err(large());
    }
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let mut budget = MAX_NODES;
    let document = Bounded {
        left: &mut budget,
        depth: 0,
    }
    .deserialize(&mut parser)
    .map_err(|_| invalid())?;
    parser.end().map_err(|_| invalid())?;
    let root = document.as_object().ok_or_else(invalid)?;
    if root.get("version").and_then(Value::as_str) != Some(VERSION) {
        return Err(AppError::validation(Msg::new("core.transfer.version")));
    }
    let mut found = false;
    for key in LISTS {
        if let Some(value) = root.get(key) {
            value.as_array().ok_or_else(invalid)?;
            found = true;
        }
    }
    for key in OBJECTS {
        if let Some(value) = root.get(key) {
            value.as_object().ok_or_else(invalid)?;
            found = true;
        }
    }
    if !found {
        return Err(AppError::validation(Msg::new("core.transfer.empty")));
    }
    if root.get("redacted").is_some_and(|v| !v.is_boolean())
        || root
            .get("activeDnsProfileId")
            .is_some_and(|v| !v.is_string() && !v.is_null())
    {
        return Err(invalid());
    }
    Ok(document)
}

/// Compact export with the same size and complexity limits as import. Never
/// publish an otherwise valid backup which this client cannot read back.
pub fn encode(document: &Value) -> AppResult<Zeroizing<Vec<u8>>> {
    struct Output(Zeroizing<Vec<u8>>);
    impl Write for Output {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > MAX_BYTES - self.0.len() {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut output = Output(Zeroizing::new(Vec::new()));
    serde_json::to_writer(&mut output, document).map_err(|_| large())?;
    parse(&output.0)?;
    Ok(output.0)
}

struct Bounded<'a> {
    left: &'a mut usize,
    depth: usize,
}
impl Bounded<'_> {
    fn child(&mut self) -> Bounded<'_> {
        Bounded {
            left: self.left,
            depth: self.depth + 1,
        }
    }
}
impl<'de> DeserializeSeed<'de> for Bounded<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        if *self.left == 0 || self.depth > MAX_DEPTH {
            return Err(D::Error::custom("configuration too complex"));
        }
        *self.left -= 1;
        deserializer.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Bounded<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded configuration value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid number"))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(self.child())? {
            if out.len() >= MAX_LIST {
                return Err(A::Error::custom("too many entries"));
            }
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.len() >= MAX_LIST || out.contains_key(&key) {
                return Err(A::Error::custom("duplicate or excessive fields"));
            }
            out.insert(key, map.next_value_seed(self.child())?);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests;
