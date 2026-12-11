//! JSON string values that carry more content, read like a pasted text (profiles spec §3.4): JSON
//! documents anywhere in the string, then Clash YAML, a WireGuard file and share links in the rest, each
//! format adding its entries; up to two base64 layers.
use std::borrow::Cow;

use serde_json::Value;

use super::{Out, walk};
use crate::common::b64::base64_text;
use crate::text::{JsonDocuments, blank_spans};

/// Base64 layers unwrapped inside a JSON string (profiles spec §2.4: 2 for strings in JSON).
const BASE64_LAYERS: usize = 2;

/// Imports what the string `s` carries; true when anything came out of it.
pub(super) fn import(s: &str, depth: usize, out: &mut Out) -> bool {
    let mut layer = Cow::Borrowed(s);
    for level in 0..=BASE64_LAYERS {
        if layer_import(&layer, depth, out) {
            return true;
        }
        if level == BASE64_LAYERS {
            break;
        }
        match base64_text(&layer) {
            Some(next) => layer = Cow::Owned(next),
            None => break,
        }
    }
    false
}

fn layer_import(text: &str, depth: usize, out: &mut Out) -> bool {
    let before = out.len();
    let scan = JsonDocuments::scan(text);
    let mut taken = Vec::new();
    // A standalone JSON preamble can obscure a YAML list. Find it before consuming its
    // inline JSON-syntax entries as individual (and usually invalid) sing-box outbounds.
    let clash = crate::clash::parse_clash(text).or_else(|| {
        if !text.contains("proxies") {
            return None;
        }
        let alone: Vec<_> = scan
            .candidates()
            .filter_map(|(span, standalone)| standalone.then_some(span))
            .collect();
        if alone.is_empty() {
            return None;
        }
        crate::clash::parse_clash(&blank_spans(text, &alone))
    });
    for (span, standalone) in scan.candidates() {
        if out.stopped {
            return true;
        }
        if clash.is_some() && !standalone {
            continue;
        }
        if let Some(Ok(value)) = text.get(span.clone()).map(serde_json::from_str::<Value>)
            && walk(&value, depth + 1, None, out)
        {
            taken.push(span);
        }
    }
    if out.stopped {
        return true;
    }
    let rest = match taken.is_empty() {
        true => Cow::Borrowed(text),
        false => Cow::Owned(blank_spans(text, &taken)),
    };
    if let Some(cut) = scan.truncation(clash.is_some()) {
        out.send(Err(cut));
    }
    if let Some(report) = clash {
        out.extend(report);
    }
    // Mixed bulk exports can contain a .conf as a JSON string when there is
    // no lossless link, engine endpoint or mihomo representation.
    if !out.stopped
        && rest.contains('[')
        && let Some(result) = crate::wg_ini::parse_wg_ini(&rest)
    {
        out.push(result, || "[Interface]".to_owned());
    }
    // Share-link schemes only: `http(s)://` in JSON are web pages, feed URLs or local proxy
    // settings far more often than keys.
    if out.stopped {
        return true;
    }
    for link in crate::text::uri_candidates(&rest) {
        if out.stopped {
            break;
        }
        out.push(crate::uri::parse_uri(link), || crate::uri::excerpt(link));
    }
    out.len() > before
}
