//! Read-only preflight and postflight for interactive repair. A prior failure
//! is a reason to look again, not authority to reset unrelated Windows policy.
use std::path::Path;

use super::journal::{Journals, Trust};
use super::{Outcome, files, firewall, procs, tasks, trust, wfp};

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Evidence {
    pub journals: Option<Journals>,
    pub processes: bool,
    pub firewall: bool,
    pub inventory: firewall::Inventory,
    pub wfp: bool,
    pub tasks: bool,
    pub files: bool,
    pub adapters: bool,
    pub tun: bool,
}

impl Evidence {
    pub fn empty(&self) -> bool {
        self == &Self::default()
    }

    /// Unknown ownership or a failed read is never a reason to replay a
    /// different (heuristic) repair. Nothing in the marker authorizes changes.
    pub fn read(root: &Path) -> Option<Self> {
        // Resolve aliases for the elevated desktop repair only after the
        // parent directory has passed the same checks as the journals.
        let matches =
            std::cell::LazyCell::new(|| firewall::singtun_matcher(&[], &root.join("runtime")));
        Self::read_with(root, |name| matches(name))
    }

    /// A service inspection must not open paths from firewall display names
    /// as SYSTEM. Compare those names as text against the fixed 1.x layout.
    /// Any surviving staged directory is itself inventoried by `files`.
    pub fn inspect(root: &Path) -> Option<Self> {
        let runtime = root.join("runtime");
        Self::read_with(root, |name| firewall::is_singtun_rule(name, &[], &runtime))
    }

    fn read_with(root: &Path, singtun: impl Fn(&str) -> bool) -> Option<Self> {
        // Journals::read checks ownership and ACLs of the root first, even
        // when manifests is absent. Never walk a newly created untrusted root.
        let journals = Journals::read(root, &trust::check);
        let present = match std::fs::symlink_metadata(root) {
            Ok(_) => {
                trust::check(root, true).ok()?;
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return None,
        };
        let mut evidence = if present {
            Self::from_files(root, &journals, &trust::check)?
        } else if Self::default().matches(&journals) {
            Self::default()
        } else {
            return None;
        };
        evidence.inventory = firewall::Inventory::read(singtun, &journals)?;
        evidence.tasks = tasks::pending()?;
        evidence.wfp = wfp::pending()?;
        if !present {
            return Some(evidence);
        }
        let runtime = root.join("runtime");
        match std::fs::symlink_metadata(&runtime) {
            Ok(m) if files::plain_directory(&m) => {
                let scan =
                    vpnte_winnet::process::find_under(&[runtime], &procs::RUNTIME_NAMES).ok()?;
                if !scan.unknown.is_empty() {
                    return None;
                }
                evidence.processes = !scan.owned.is_empty();
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
        Some(evidence)
    }

    pub fn matches(&self, journals: &Journals) -> bool {
        journals.record().outcome == Outcome::Done
            && match &self.journals {
                Some(known) => known == journals,
                None => {
                    journals.firewall.valid().is_none()
                        && journals.policy.valid().is_none()
                        && journals.adapters.valid().is_none()
                        && journals.tun_owner.valid().is_none()
                }
            }
    }

    fn from_files(root: &Path, journals: &Journals, trust: Trust<'_>) -> Option<Self> {
        if journals.record().outcome != Outcome::Done
            || journals
                .adapters
                .valid()
                .is_some_and(|j| !j.skipped.is_empty())
            || journals
                .firewall
                .valid()
                .is_some_and(|j| !j.skipped.is_empty())
        {
            return None;
        }
        let firewall = journals.firewall.valid().is_some() || journals.policy.valid().is_some();
        let adapters = journals.adapters.valid().is_some();
        let tun = journals.tun_owner.valid().is_some();
        let files = files::pending(root, trust)? || firewall || adapters || tun;
        Some(Self {
            journals: (firewall || adapters || tun).then(|| journals.clone()),
            firewall,
            adapters,
            tun,
            files,
            ..Self::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy::{journal, trust::Untrusted};
    use crate::test_support::TempDir;

    #[test]
    fn inspection_rejects_an_untrusted_root_even_without_manifests() {
        let dir = TempDir::new("inventory-untrusted");
        let staged = dir.write(r"runtime\id\tun-runtime\config.json", b"keep");
        assert!(trust::check(dir.path(), true).is_err());
        assert_eq!(Evidence::inspect(dir.path()), None);
        assert_eq!(std::fs::read(staged).unwrap(), b"keep");
    }

    #[test]
    fn evidence_legacy_inventory_does_not_delete_replay_or_infer_from_foreign_files() {
        let dir = TempDir::new("legacy-inventory");
        let root = dir.path();
        let manifests = root.join("manifests");
        let capture = root.join("runtime/id/traffic-forensics");
        for path in [&manifests, &capture] {
            std::fs::create_dir_all(path).unwrap();
        }
        let backup = manifests.join("windows-firewall-before-reset-one.wfw");
        std::fs::write(&backup, b"user backup").unwrap();
        let read =
            |trust: Trust<'_>| Evidence::from_files(root, &Journals::read(root, trust), trust);
        let trusted = |_: &Path, _: bool| Ok(());
        assert!(read(&trusted).unwrap().empty());
        assert_eq!(read(&|_, _| Err(Untrusted::Unreadable)), None);
        assert!(manifests.exists() && capture.exists() && backup.exists());
        let policy = manifests.join(journal::POLICY);
        for bad in [
            "{",
            r#"{"owner":"other","schemaVersion":1,"strictMode":true}"#,
        ] {
            std::fs::write(&policy, bad).unwrap();
            assert_eq!(read(&trusted), None);
            assert_eq!(std::fs::read_to_string(&policy).unwrap(), bad);
        }
        std::fs::write(
            &policy,
            r#"{"schemaVersion":1,"owner":"VPNTE","strictMode":false}"#,
        )
        .unwrap();
        let evidence = read(&trusted).unwrap();
        assert!(evidence.firewall && evidence.files);
        assert!(!evidence.adapters && !evidence.tun && !evidence.tasks);
        assert!(policy.exists(), "checking cannot consume the journal");
        std::fs::remove_file(&policy).unwrap();
        let staged = root.join("runtime/id/tun-runtime");
        std::fs::create_dir(&staged).unwrap();
        assert!(read(&trusted).unwrap().files && staged.exists());
        let result = files::clean(root, &[], &trusted);
        assert!(result.changed && result.outcome == Outcome::Done);
        assert!(read(&trusted).unwrap().empty());
        assert!(!staged.exists() && backup.exists() && capture.exists());
    }
}
