//! Restricted elevated helper: fixed verb, fixed SCM-installed binary and typed parameters.
use crate::pipe::client::{Client, ServerCheck};
use crate::proto::{Reply, Request};
use crate::scm::manage;
use crate::{paths, sddl};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use vpnte_base::types::KillSwitchLevel;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
};
pub fn valid_recovery_ticket(t: &str) -> bool {
    t.len() == 32
        && t.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn parse_recovery_level(level: &str) -> Option<KillSwitchLevel> {
    match level {
        "off" => Some(KillSwitchLevel::Off),
        "standard" => Some(KillSwitchLevel::Standard),
        "strict" => Some(KillSwitchLevel::Strict),
        _ => None,
    }
}
struct InstalledHelper {
    path: PathBuf,
    _pins: Vec<File>,
}
fn choose_exe() -> io::Result<InstalledHelper> {
    let expected = paths::install_dir()?.join(paths::EXE_NAME);
    let got = manage::installed_binary()
        .map_err(io::Error::other)?
        .ok_or(io::ErrorKind::NotFound)?;
    // Refuse aliases and reparse ancestry, even when they happen to canonicalize to the same
    // current target. Only the fixed Program Files path chosen by the known-folder API is used.
    if got != expected {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let chain: Vec<_> = expected.ancestors().filter(|p| p.has_root()).collect();
    let mut pins = Vec::with_capacity(chain.len());
    for p in chain.into_iter().rev() {
        let handle = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(p)?;
        let m = handle.metadata()?;
        if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
            || (p == expected) != m.is_file()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        pins.push(handle);
    }
    let dir = expected.parent().ok_or(io::ErrorKind::InvalidInput)?;
    for p in [
        expected.as_path(),
        dir,
        dir.parent().ok_or(io::ErrorKind::InvalidInput)?,
    ] {
        if !sddl::path_admin_only(p) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(InstalledHelper {
        path: expected,
        _pins: pins,
    })
}
pub fn request_policy_recovery(
    ticket: &str,
    level: KillSwitchLevel,
) -> io::Result<super::Elevated> {
    if !valid_recovery_ticket(ticket) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let exe = choose_exe()?;
    let word = match level {
        KillSwitchLevel::Off => "off",
        KillSwitchLevel::Standard => "standard",
        KillSwitchLevel::Strict => "strict",
    };
    super::run_elevated(
        &exe.path,
        &format!("reconfirm-protection --ticket {ticket} --level {word}"),
    )
}
pub async fn confirm_current(ticket: &str, level: KillSwitchLevel) -> io::Result<()> {
    if !valid_recovery_ticket(ticket) || !vpnte_winnet::elevation::is_elevated() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let _pinned_helper = choose_exe()?;
    let check = ServerCheck::ScmProcess;
    let mut client = Client::connect(sddl::PIPE_NAME, &check, std::time::Duration::from_secs(4))
        .await
        .map_err(io::Error::other)?;
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        client.call(Request::ConfirmPolicyRecovery {
            ticket: ticket.to_owned(),
            level,
        }),
    )
    .await
    .map_err(io::Error::other)?
    .map_err(io::Error::other)?;
    if matches!(r, Reply::Done { removing: false }) {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}
