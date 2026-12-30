//! Windows Firewall leftovers (spec §6.6 step 3, review D4): the old kill switch's
//! `VPNTE-killswitch*` rules and the profile outbound defaults it changed, and sing-box's own
//! `sing-tun (<engine path>)` inbound rules, which sing-tun adds for its system TCP stack and
//! never removes. Rules are only ever deleted, never written.
use std::path::{Path, PathBuf};

use vpnte_winnet::wfp::FwProfile;
use windows::Win32::Foundation::{E_ACCESSDENIED, E_UNEXPECTED};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK, NET_FW_PROFILE_TYPE2,
    NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC, NetFwPolicy2,
};
use windows::Win32::Storage::FileSystem::GetShortPathNameW;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::{VARIANT, VT_DISPATCH, VariantClear};
use windows::core::{BSTR, HSTRING, Interface, PCWSTR};

use super::com::Com;
use super::journal::{FirewallJournal, Journals, Outbound};
use super::report::{CleanupReport, Outcome, StepId, StepRecord};

/// Name prefix of every rule the old kill switch wrote (the COM `Name` is the display name, so
/// rules of the older NetSecurity code path match too).
pub(crate) const RULE_PREFIX: &str = "VPNTE-killswitch";
/// File name of the engine in the resources dir of an install.
pub(crate) const ENGINE_EXE: &str = "sing-box.exe";

pub(crate) const PROFILES: [FwProfile; 3] =
    [FwProfile::Domain, FwProfile::Private, FwProfile::Public];

/// A profile's default outbound action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Allow,
    Block,
}

/// `Name` starts with `VPNTE-killswitch`, ordinal ignore case.
pub(crate) fn is_owned_rule(name: &str) -> bool {
    name.get(..RULE_PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(RULE_PREFIX))
}

/// `sing-tun (<path>)` for one of our engines: an install's `sing-box.exe` in `engines`, or an
/// old staged copy `<runtime>\<instance>\tun-runtime\vpnte-sing-box.exe`. sing-tun names the
/// rule after `filepath.Abs(argv[0])`, so the path keeps the launcher's spelling: compare
/// ignoring case and a `\\?\` prefix.
pub(crate) fn is_singtun_rule(name: &str, engines: &[PathBuf], runtime: &Path) -> bool {
    let Some(path) = rule_path(name) else {
        return false;
    };
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    if engines
        .iter()
        .any(|e| e.to_str().is_some_and(|e| eq_ci(e, path)))
    {
        return true;
    }
    let Some(root) = runtime.to_str() else {
        return false;
    };
    let root = root.trim_end_matches('\\');
    let rest = match path.get(..root.len()) {
        Some(head) if eq_ci(head, root) => &path[root.len()..],
        _ => return false,
    };
    let parts: Vec<&str> = rest.split('\\').collect();
    matches!(parts.as_slice(), ["", instance, dir, exe]
        if !instance.is_empty() && *instance != "." && *instance != ".."
            && dir.eq_ignore_ascii_case("tun-runtime")
            && exe.eq_ignore_ascii_case("vpnte-sing-box.exe"))
}

/// What to do with the profile defaults (spec §6.6 step 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProfilePlan {
    /// Legacy strict evidence: every profile now at Block goes back to Allow (B31: the old boot
    /// task set Block without a journal, so saved values cannot be trusted).
    ResetBlocks,
    /// Restore the journal's values (`NotConfigured` → Allow: COM cannot write it and the local
    /// default outbound is Allow).
    Restore(Vec<(FwProfile, Action)>),
    /// Our rules exist without a usable journal: all three to Allow, with a warning.
    AllowAll,
    /// Foreign policy: never touched (a remaining Block is reported by the protection status).
    Untouched,
}

pub(crate) fn plan(
    strict_evidence: bool,
    journal: Option<&FirewallJournal>,
    owned_rules: bool,
) -> ProfilePlan {
    if strict_evidence {
        return ProfilePlan::ResetBlocks;
    }
    if let Some(journal) = journal {
        let restore = journal.profiles.iter().map(|&(profile, saved)| {
            let action = match saved {
                Outbound::Block => Action::Block,
                Outbound::Allow | Outbound::NotConfigured => Action::Allow,
            };
            (profile, action)
        });
        return ProfilePlan::Restore(restore.collect());
    }
    match owned_rules {
        true => ProfilePlan::AllowAll,
        false => ProfilePlan::Untouched,
    }
}

/// The writes `plan` needs given the `current` defaults (unchanged profiles are not written).
pub(crate) fn writes(
    plan: &ProfilePlan,
    current: &[(FwProfile, Action)],
) -> Vec<(FwProfile, Action)> {
    let differs = |&(profile, action): &(FwProfile, Action)| {
        current.iter().any(|&(p, a)| p == profile && a != action)
    };
    let wanted: Vec<(FwProfile, Action)> = match plan {
        ProfilePlan::ResetBlocks | ProfilePlan::AllowAll => {
            PROFILES.iter().map(|&p| (p, Action::Allow)).collect()
        }
        ProfilePlan::Restore(list) => list.clone(),
        ProfilePlan::Untouched => Vec::new(),
    };
    wanted.into_iter().filter(differs).collect()
}

/// Paths compare case-insensitively on Windows.
fn eq_ci(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Removal rounds before giving up (each round re-enumerates).
const MAX_ROUNDS: usize = 8;

/// The firewall policy object (in-proc COM). Field order: the interface is released before
/// COM is left.
struct Policy {
    policy: INetFwPolicy2,
    _com: Com,
}

impl Policy {
    fn open() -> windows::core::Result<Self> {
        let com = Com::enter(false);
        // SAFETY: COM is initialised on this thread for the lifetime of `com`.
        let policy = unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)? };
        Ok(Self { policy, _com: com })
    }

    /// Every rule name, duplicates kept (the old app wrote two rules per loopback name).
    fn rule_names(&self) -> windows::core::Result<Vec<String>> {
        // SAFETY: live interface pointers; each VARIANT is cleared after its dispatch pointer
        // was cloned (AddRef), so nothing leaks or is released twice.
        unsafe {
            let items: IEnumVARIANT = self.policy.Rules()?._NewEnum()?.cast()?;
            let mut names = Vec::new();
            loop {
                let mut slot = [VARIANT::default()];
                let mut fetched = 0u32;
                let hr = items.Next(&mut slot, &mut fetched);
                hr.ok()?;
                if fetched == 0 {
                    break;
                }
                let inner = &slot[0].Anonymous.Anonymous;
                let dispatch = match inner.vt {
                    VT_DISPATCH => (*inner.Anonymous.pdispVal).clone(),
                    _ => None,
                };
                VariantClear(&mut slot[0])?;
                let rule = dispatch
                    .ok_or_else(|| windows::core::Error::from_hresult(E_UNEXPECTED))?
                    .cast::<INetFwRule>()?;
                names.push(rule.Name()?.to_string());
            }
            Ok(names)
        }
    }

    /// Deletes every rule `owned` matches and re-enumerates until none is left: `Remove`
    /// takes a name and several rules may share it.
    fn remove(
        &self,
        owned: impl Fn(&str) -> bool,
        expected: Option<&[String]>,
    ) -> Result<usize, String> {
        let mut removed = 0;
        let mut previous = expected.map(<[String]>::to_vec);
        for _ in 0..MAX_ROUNDS {
            let names = self
                .rule_names()
                .map_err(|e| format!("rules unreadable: {e}"))?;
            let mut names: Vec<String> = names.into_iter().filter(|n| owned(n)).collect();
            if let Some(known) = &mut previous {
                names.sort_unstable();
                if (removed == 0 && *known != names) || !subset(&names, known) {
                    return Err("firewall rules changed during inspection".into());
                }
                known.clone_from(&names);
            }
            if names.is_empty() {
                return Ok(removed);
            }
            // SAFETY: live interface pointer.
            let rules =
                unsafe { self.policy.Rules() }.map_err(|e| format!("rules unreadable: {e}"))?;
            for name in &names {
                // SAFETY: plain COM call; the BSTR outlives it.
                match unsafe { rules.Remove(&BSTR::from(name.as_str())) } {
                    Ok(()) => removed += 1,
                    Err(e) if e.code() == E_ACCESSDENIED => {
                        return Err(format!("removal denied: {e}"));
                    }
                    // Typically the name went with an earlier call; the next round decides.
                    Err(e) => tracing::debug!(error = %e, "firewall rule removal failed"),
                }
            }
        }
        Err("rules still present after repeated removal".into())
    }

    fn outbound(&self, profile: FwProfile) -> windows::core::Result<Action> {
        // SAFETY: live interface pointer; a single profile bit.
        let action = unsafe {
            self.policy
                .get_DefaultOutboundAction(profile_type(profile))?
        };
        match action {
            NET_FW_ACTION_BLOCK => Ok(Action::Block),
            NET_FW_ACTION_ALLOW => Ok(Action::Allow),
            _ => Err(windows::core::Error::from_hresult(E_UNEXPECTED)),
        }
    }

    /// Writes and reads back.
    fn set_outbound(&self, profile: FwProfile, action: Action) -> Result<(), String> {
        let value = match action {
            Action::Allow => NET_FW_ACTION_ALLOW,
            Action::Block => NET_FW_ACTION_BLOCK,
        };
        // SAFETY: live interface pointer; a single profile bit and a valid action.
        unsafe {
            self.policy
                .put_DefaultOutboundAction(profile_type(profile), value)
        }
        .map_err(|e| format!("{profile:?}: {e}"))?;
        match self.outbound(profile) {
            Ok(read) if read == action => Ok(()),
            Ok(read) => Err(format!("{profile:?}: reads back {read:?}")),
            Err(e) => Err(format!("{profile:?}: read-back failed: {e}")),
        }
    }
}

/// Sorted multisets: two rules with the same display name are still two rules.
fn subset(actual: &[String], allowed: &[String]) -> bool {
    let mut rest = allowed.iter();
    actual.iter().all(|name| rest.any(|item| item == name))
}

fn profile_type(profile: FwProfile) -> NET_FW_PROFILE_TYPE2 {
    match profile {
        FwProfile::Domain => NET_FW_PROFILE2_DOMAIN,
        FwProfile::Private => NET_FW_PROFILE2_PRIVATE,
        FwProfile::Public => NET_FW_PROFILE2_PUBLIC,
    }
}

/// Step 3: profile defaults first, then the old kill switch's rules. Sets the report's
/// Windows Firewall notice flags.
pub(super) fn clean_kill_switch(
    journals: &Journals,
    report: &mut CleanupReport,
    expected: Option<&Inventory>,
) -> StepRecord {
    let step = StepId::Firewall;
    let failed = |detail: String| StepRecord::new(step, Outcome::Failed, detail);
    if journals.profiles_pending() {
        return failed(
            "firewall journal or policy temporarily unreadable; profiles and rules kept".into(),
        );
    }
    let policy = match Policy::open() {
        Ok(p) => p,
        Err(e) => return failed(format!("Windows Firewall unavailable: {e}")),
    };
    let mut rules = match policy.rule_names() {
        Ok(names) => names
            .into_iter()
            .filter(|n| is_owned_rule(n))
            .collect::<Vec<_>>(),
        Err(e) => return failed(format!("rules unreadable: {e}")),
    };
    rules.sort_unstable();
    let plan = plan(
        journals.strict_evidence(),
        journals.firewall.valid(),
        !rules.is_empty(),
    );
    let mut current = Vec::new();
    for profile in PROFILES {
        match policy.outbound(profile) {
            Ok(action) => current.push((profile, action)),
            Err(e) => return failed(format!("{profile:?} profile unreadable: {e}")),
        }
    }
    if let Some(inventory) = expected
        && !inventory.permits(&rules, &current, &plan)
    {
        return failed("unconfirmed firewall defaults or rules; kept".into());
    }
    let mut done = Vec::new();
    let mut errors = Vec::new();
    for (profile, action) in writes(&plan, &current) {
        match policy.set_outbound(profile, action) {
            Ok(()) => done.push(format!("{profile:?} -> {action:?}")),
            Err(e) => errors.push(e),
        }
    }
    let changed_profiles = !done.is_empty();
    let mut profiles = match done.is_empty() {
        true => format!("profiles unchanged ({})", plan_name(&plan)),
        false => format!("profiles {} ({})", done.join(", "), plan_name(&plan)),
    };
    if let (ProfilePlan::Restore(_), Some(journal)) = (&plan, journals.firewall.valid())
        && !journal.skipped.is_empty()
    {
        profiles.push_str(&format!("; skipped: {}", journal.skipped.join(", ")));
    }
    if !errors.is_empty() {
        // Keep the rules: removing the old LAN / DHCP / loopback allows under a Block that
        // could not be reset would cut more traffic than it frees. No "reset to Allow" notice
        // either: a profile still at Block would make it false.
        let detail = format!("{profiles}; failed: {}; rules kept", errors.join("; "));
        return failed(detail).changed(changed_profiles);
    }
    report.firewall_reset |= plan == ProfilePlan::ResetBlocks && changed_profiles;
    report.firewall_allow_all |= plan == ProfilePlan::AllowAll && changed_profiles;
    match policy.remove(is_owned_rule, expected.map(|i| i.rules.as_slice())) {
        Ok(removed) => {
            let detail = format!("{profiles}; {removed} {RULE_PREFIX}* rules removed");
            StepRecord::new(step, Outcome::Done, detail).changed(changed_profiles || removed > 0)
        }
        Err(e) => failed(format!("{profiles}; {e}")).changed(changed_profiles),
    }
}

fn plan_name(plan: &ProfilePlan) -> &'static str {
    match plan {
        ProfilePlan::ResetBlocks => "old strict mode: Block reset to Allow",
        ProfilePlan::Restore(_) => "restored from firewall.json",
        ProfilePlan::AllowAll => "rules without a journal: all Allow",
        ProfilePlan::Untouched => "no evidence: left as is",
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Inventory {
    rules: Vec<String>,
    profiles: Vec<(FwProfile, Action)>,
    pub singtun: Vec<String>,
}

impl Inventory {
    /// Interactive repairs must not replay the first-install fallback that
    /// sets every outbound default to Allow. A historical journal by itself
    /// is not evidence that the user's current defaults belong to us.
    fn permits(
        &self,
        rules: &[String],
        current: &[(FwProfile, Action)],
        plan: &ProfilePlan,
    ) -> bool {
        self.rules == rules
            && self.profiles == current
            && *plan != ProfilePlan::AllowAll
            && (writes(plan, current).is_empty()
                || (!rules.is_empty() && matches!(plan, ProfilePlan::Restore(_))))
    }

    /// Inventory of the old kill switch and the staged runtime. No profile writes.
    pub fn read(runtime: &Path, paths: RulePaths, journals: &Journals) -> Option<Self> {
        let singtun = singtun_matcher(&[], runtime, paths)?;
        let policy = Policy::open().ok()?;
        let mut names = policy.rule_names().ok()?;
        names.sort_unstable();
        let mut inventory = Self::default();
        for name in names {
            if is_owned_rule(&name) {
                inventory.rules.push(name);
            } else if singtun(&name) {
                inventory.singtun.push(name);
            }
        }
        if !inventory.rules.is_empty() && journals.firewall.valid().is_none() {
            return None;
        }
        if !inventory.rules.is_empty()
            || journals.firewall.valid().is_some()
            || journals.policy.valid().is_some()
        {
            for profile in PROFILES {
                inventory
                    .profiles
                    .push((profile, policy.outbound(profile).ok()?));
            }
            let plan = plan(
                journals.strict_evidence(),
                journals.firewall.valid(),
                !inventory.rules.is_empty(),
            );
            if !inventory.permits(&inventory.rules, &inventory.profiles, &plan) {
                return None;
            }
        }
        Some(inventory)
    }
}

/// The old launcher appended fixed components to the spelling of ProgramData
/// it inherited. Query only that known folder: the staged copy can be long gone.
fn short_program_data(data: &Path) -> Option<PathBuf> {
    if !drive_rooted(data) {
        return None;
    }
    let wide = HSTRING::from(data.as_os_str());
    let mut buf = vec![0u16; 32_768];
    // SAFETY: `wide` is NUL-terminated and `buf` is writable for the entire call.
    let n = unsafe { GetShortPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    // Volumes without short names return the original path, not an error.
    let path = PathBuf::from(String::from_utf16(&buf[..n]).ok()?);
    drive_rooted(&path).then_some(path)
}

pub(super) enum RulePaths {
    /// Service: only look up the fixed ProgramData folder, never a rule's path.
    FixedOnly,
    /// Desktop cleanup also recognizes existing aliases of a staged executable.
    ResolveExisting,
}

fn singtun_matcher(
    engines: &[PathBuf],
    runtime: &Path,
    paths: RulePaths,
) -> Option<impl Fn(&str) -> bool + use<>> {
    // runtime = <known ProgramData>\VPNTE\runtime. The suffix is literal,
    // including when there is no longer a VPNTE directory on disk.
    let data = runtime.parent()?.parent()?;
    let short = short_program_data(data)?;
    let mut runtimes = vec![runtime.to_path_buf()];
    if short != data {
        runtimes.push(short.join(runtime.strip_prefix(data).ok()?));
    }
    let resolve = matches!(paths, RulePaths::ResolveExisting);
    let mut known = engines.to_vec();
    if resolve {
        known.extend(engines.iter().filter_map(|e| long_path(e)));
        runtimes.extend(long_path(runtime));
    }
    Some(move |name: &str| {
        let Some(path) = rule_path(name) else {
            return false;
        };
        let source = Path::new(path);
        if !drive_rooted(source) {
            return false;
        }
        let ours = |name: &str| runtimes.iter().any(|r| is_singtun_rule(name, &known, r));
        let direct = ours(name);
        if direct || !resolve {
            return direct;
        }
        long_path(source).is_some_and(|p| ours(&format!("sing-tun ({})", p.display())))
    })
}

/// sing-box's `sing-tun (<path>)` rules for our engine paths (also run by uninstall).
pub(super) fn clean_singtun(
    engines: &[PathBuf],
    runtime: &Path,
    expected: Option<&[String]>,
) -> StepRecord {
    let step = StepId::SingTunRules;
    let Some(ours) = singtun_matcher(engines, runtime, RulePaths::ResolveExisting) else {
        return StepRecord::new(step, Outcome::Failed, "ProgramData path unavailable");
    };
    let removed = Policy::open()
        .map_err(|e| format!("Windows Firewall unavailable: {e}"))
        .and_then(|policy| policy.remove(ours, expected));
    match removed {
        Ok(0) => StepRecord::new(step, Outcome::Done, "no sing-tun rules of our engines"),
        Ok(n) => StepRecord::new(step, Outcome::Done, format!("{n} sing-tun rules removed"))
            .changed(true),
        Err(e) => StepRecord::new(step, Outcome::Failed, e),
    }
}

/// The path inside `sing-tun (<path>)`.
fn rule_path(name: &str) -> Option<&str> {
    name.strip_prefix("sing-tun (")?.strip_suffix(')')
}

/// Rule names are descriptive text, not an instruction to contact a file
/// share. Check the original spelling before any filesystem call and
/// check the resolved spelling again in case a link changed the prefix.
fn drive_rooted(path: &Path) -> bool {
    use std::path::{Component, Prefix};

    path.is_absolute()
        && matches!(
            path.components().next(),
            Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        )
}

/// The long, canonical spelling of an existing local path (`\\?\` removed; network paths are
/// never ours).
pub(crate) fn long_path(path: &Path) -> Option<PathBuf> {
    if !drive_rooted(path) {
        return None;
    }
    let canonical = std::fs::canonicalize(path).ok()?;
    if !drive_rooted(&canonical) {
        return None;
    }
    let text = canonical.to_str()?;
    let local = text
        .strip_prefix(r"\\?\")
        .filter(|t| !t.starts_with(r"UNC\"))?;
    Some(PathBuf::from(local))
}

#[cfg(test)]
mod tests;
