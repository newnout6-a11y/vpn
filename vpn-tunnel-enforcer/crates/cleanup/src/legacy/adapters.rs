//! Adapter leftovers of the old lockdown (spec §2.5, §6.6 step 5): IPv6 bindings it turned
//! off and static DNS it pinned to the TUN resolver, per adapter and per field independently
//! (a removed USB NIC must not strand another NIC's DNS). Only what the journal proves is
//! restored, and only while the adapter still shows the old app's state: a DNS list the user
//! changed since is left alone.
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

use vpnte_winnet::adapters::{self, AdapterStatus};
use windows::core::GUID;

use super::journal::{AdapterJournal, AdapterRecord, DnsSource, Journals, Slot, Transition};
use super::netcfg;
use super::report::{Outcome, StepId, StepRecord};

/// The old TUN's addresses: never a user's original DNS (B13, B15).
pub(crate) const TUN_RESOLVERS: [Ipv4Addr; 2] = [
    Ipv4Addr::new(192, 168, 250, 253),
    Ipv4Addr::new(192, 168, 250, 254),
];

/// What the journal asks for one adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdapterPlan {
    pub enable_ipv6: bool,
    /// Static IPv4 DNS to restore (`[]` = DHCP); `None` = DNS was not forced.
    pub dns: Option<Vec<Ipv4Addr>>,
}

pub(crate) fn plan_adapter(r: &AdapterRecord) -> AdapterPlan {
    let dns = r.forced_dns_to.as_ref().filter(|f| !f.is_empty()).map(|_| {
        let mut servers: Vec<Ipv4Addr> = Vec::new();
        for ip in &r.dns_servers {
            if let IpAddr::V4(v4) = ip
                && !TUN_RESOLVERS.contains(v4)
                && !servers.contains(v4)
            {
                servers.push(*v4);
            }
        }
        match r.dns_source {
            DnsSource::Static if !servers.is_empty() => servers,
            _ => Vec::new(),
        }
    });
    AdapterPlan {
        enable_ipv6: r.forced_ipv6_off && r.ipv6_enabled,
        dns,
    }
}

/// Whether to write `target` given the adapter's `current` static list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsAction {
    /// Already as recorded.
    Nothing,
    /// Still pinned by the old app: write the target.
    Set,
    /// Changed since the lockdown (by the user or the old boot task): left alone.
    Changed,
}

/// Act only while every current server is one the old app forced (or a TUN resolver).
pub(crate) fn dns_action(
    target: &[Ipv4Addr],
    forced: &[IpAddr],
    current: &[Ipv4Addr],
) -> DnsAction {
    if current == target {
        return DnsAction::Nothing;
    }
    let pinned = |ip: &Ipv4Addr| TUN_RESOLVERS.contains(ip) || forced.contains(&IpAddr::V4(*ip));
    match !current.is_empty() && current.iter().all(pinned) {
        true => DnsAction::Set,
        false => DnsAction::Changed,
    }
}

/// Teredo / 6to4 / ISATAP are not restored: that needs `netsh`, which the app never runs.
/// The recorded prior states are reported so they can be restored by hand.
fn transition_note(t: &Transition) -> Option<String> {
    let states: Vec<String> = [
        ("teredo", &t.teredo),
        ("6to4", &t.six_to_four),
        ("isatap", &t.isatap),
    ]
    .into_iter()
    .filter_map(|(name, state)| state.as_ref().map(|s| format!("{name}={s}")))
    .collect();
    (!states.is_empty()).then(|| {
        format!(
            "transition technologies left as is (recorded before: {})",
            states.join(", ")
        )
    })
}

/// A step's record plus whether its journal may now be deleted.
pub(crate) struct Replayed {
    pub record: StepRecord,
    pub journal_done: bool,
}

/// Step 5 (writes need elevation): the adapter journal, or without a usable one the decided
/// heuristic (physical adapters whose static DNS is only the TUN resolver go back to DHCP).
pub(crate) fn restore(journals: &Journals) -> Replayed {
    match &journals.adapters {
        Slot::Valid(journal) => replay(journal),
        Slot::Unavailable => Replayed {
            record: StepRecord::new(
                StepId::Adapters,
                Outcome::Failed,
                "adapter journal temporarily unreadable; settings kept",
            ),
            journal_done: false,
        },
        Slot::Absent | Slot::Rejected(_) => heuristic(),
    }
}

#[derive(Default)]
struct Tally {
    lines: Vec<String>,
    changed: bool,
    dns_changed: bool,
    failed: bool,
}

impl Tally {
    fn ok(&mut self, line: String, changed: bool) {
        self.changed |= changed;
        self.lines.push(line);
    }
    fn fail(&mut self, line: String) {
        self.failed = true;
        self.lines.push(line);
    }
    fn finish(self, journal_done: bool) -> Replayed {
        if self.dns_changed {
            netcfg::flush_resolver_cache();
        }
        let outcome = match self.failed {
            true => Outcome::Failed,
            false => Outcome::Done,
        };
        let detail = match self.lines.is_empty() {
            true => "nothing to restore".to_string(),
            false => self.lines.join("; "),
        };
        Replayed {
            record: StepRecord::new(StepId::Adapters, outcome, detail).changed(self.changed),
            journal_done: journal_done && !self.failed,
        }
    }
}

fn replay(journal: &AdapterJournal) -> Replayed {
    replay_with(journal, netcfg::interfaces, restore_adapter)
}

fn replay_with(
    journal: &AdapterJournal,
    mut interfaces: impl FnMut() -> Result<HashSet<GUID>, String>,
    mut restore: impl FnMut(&mut Tally, &AdapterRecord),
) -> Replayed {
    let mut t = Tally::default();
    // A single snapshot on the normal path (up to 256 journal entries).
    // Don't cache a failed read: a later NIC may still be recoverable.
    let mut snapshot = None;
    for r in &journal.adapters {
        let name = &r.alias;
        let present = match &snapshot {
            Some(ids) => ids,
            None => match interfaces() {
                Ok(ids) => snapshot.insert(ids),
                Err(e) => {
                    t.fail(format!("{name}: adapters unreadable: {e}"));
                    continue;
                }
            },
        };
        if present.contains(&r.guid) {
            restore(&mut t, r);
        } else {
            // H-06: a removed NIC has nothing left to restore.
            t.ok(format!("{name}: adapter gone"), false);
        }
    }
    let note = transition_note(&journal.transition);
    t.lines.extend(note.clone());
    t.lines
        .extend(journal.skipped.iter().map(|s| format!("{s}: skipped")));
    t.finish(note.is_none() && journal.skipped.is_empty())
}

fn restore_adapter(t: &mut Tally, r: &AdapterRecord) {
    let name = &r.alias;
    let plan = plan_adapter(r);
    if plan.enable_ipv6 {
        match netcfg::enable_ipv6(r.guid) {
            Ok(true) => t.ok(format!("{name}: IPv6 re-enabled"), true),
            Ok(false) => t.ok(format!("{name}: IPv6 already enabled"), false),
            Err(e) => t.fail(format!("{name}: IPv6 not re-enabled: {e}")),
        }
    }
    if let Some(target) = &plan.dns {
        let forced = r.forced_dns_to.as_deref().unwrap_or_default();
        dns(t, name, r.guid, target, forced);
    }
}

fn dns(t: &mut Tally, name: &str, guid: GUID, target: &[Ipv4Addr], forced: &[IpAddr]) {
    let current = match netcfg::static_dns(guid) {
        Ok(current) => current,
        Err(e) => return t.fail(format!("{name}: DNS unreadable: {e}")),
    };
    match dns_action(target, forced, &current) {
        DnsAction::Nothing => t.ok(format!("{name}: DNS already as recorded"), false),
        DnsAction::Changed => t.ok(format!("{name}: DNS changed since, left as is"), false),
        DnsAction::Set => match netcfg::set_static_dns(guid, target) {
            Ok(()) => {
                t.dns_changed = true;
                let what = if target.is_empty() {
                    "back to DHCP"
                } else {
                    "static list restored"
                };
                t.ok(format!("{name}: DNS {what}"), true);
            }
            Err(e) => t.fail(format!("{name}: DNS not restored: {e}")),
        },
    }
}

fn heuristic() -> Replayed {
    let mut t = Tally::default();
    match adapters::inventory() {
        Ok(list) => {
            for a in list.iter().filter(|a| a.physical && a.ipv4_enabled) {
                dns(&mut t, &a.alias, a.guid, &[], &[]);
            }
            // Only adapters that were actually pinned are worth a line.
            t.lines
                .retain(|l| !l.ends_with("already as recorded") && !l.ends_with("left as is"));
        }
        Err(e) => t.fail(format!("adapters unreadable: {e}")),
    }
    t.finish(true)
}

/// The old Wintun adapter of `tun-owner.json`, report only: an enabled one is reused by
/// sing-tun, a disabled one is a leftover of the old boot task (B32) that the user can remove
/// in Device Manager (no device removal here).
pub(crate) fn tun_leftover(journals: &Journals) -> Replayed {
    let step = StepId::TunAdapter;
    let Some(owner) = journals.tun_owner.valid() else {
        let detail = match journals.tun_owner {
            Slot::Absent => "no old TUN record",
            _ => "old TUN record unusable",
        };
        let record = StepRecord::new(step, Outcome::Done, detail);
        return Replayed {
            record,
            journal_done: false,
        };
    };
    // An unreadable inventory is "not checked" (retried), never a guess about the adapter.
    let listed = match adapters::inventory() {
        Ok(list) => list.into_iter().find(|a| a.guid == owner.guid),
        Err(e) => {
            return Replayed {
                record: StepRecord::new(step, Outcome::Failed, format!("adapters unreadable: {e}")),
                journal_done: false,
            };
        }
    };
    tun_presence(&owner.alias, listed.map(|a| a.status), || {
        netcfg::interfaces().map(|ids| ids.contains(&owner.guid))
    })
}

fn tun_presence(
    alias: &str,
    listed: Option<AdapterStatus>,
    present: impl FnOnce() -> Result<bool, String>,
) -> Replayed {
    let (outcome, detail) = match listed {
        Some(AdapterStatus::Disabled) => (
            Outcome::Skipped,
            format!("disabled leftover adapter {alias}: remove it in Device Manager"),
        ),
        Some(AdapterStatus::NotPresent) => (
            Outcome::Skipped,
            format!("inactive leftover adapter {alias}: remove it in Device Manager"),
        ),
        Some(_) => (
            Outcome::Done,
            format!("adapter {alias} present and enabled"),
        ),
        None => match present() {
            Ok(true) => (
                Outcome::Skipped,
                format!("inactive leftover adapter {alias}: remove it in Device Manager"),
            ),
            Ok(false) => (Outcome::Done, format!("adapter {alias} gone")),
            Err(e) => (Outcome::Failed, format!("adapters unreadable: {e}")),
        },
    };
    Replayed {
        journal_done: outcome == Outcome::Done,
        record: StepRecord::new(StepId::TunAdapter, outcome, detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(source: DnsSource, servers: &[&str], forced: Option<&[&str]>) -> AdapterRecord {
        let ips = |list: &[&str]| {
            list.iter()
                .map(|s| s.parse().unwrap())
                .collect::<Vec<IpAddr>>()
        };
        AdapterRecord {
            guid: GUID::from_u128(1),
            alias: "Wi-Fi".into(),
            ipv6_enabled: true,
            dns_servers: ips(servers),
            dns_source: source,
            forced_dns_to: forced.map(ips),
            forced_ipv6_off: true,
        }
    }

    fn v4(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    /// §6.6 step 5: IPv4 entries only, TUN resolvers removed (B13, B15); static + non-empty
    /// restores the list, anything else goes back to DHCP; DNS untouched when not forced.
    #[test]
    fn plans_per_adapter() {
        let forced: &[&str] = &["192.168.250.254"];
        let p = plan_adapter(&record(
            DnsSource::Static,
            &[
                "192.0.2.53",
                "2001:db8::53",
                "192.168.250.254",
                "192.0.2.53",
                "198.51.100.1",
            ],
            Some(forced),
        ));
        assert!(p.enable_ipv6);
        assert_eq!(p.dns, Some(vec![v4("192.0.2.53"), v4("198.51.100.1")]));
        let p = plan_adapter(&record(
            DnsSource::Static,
            &["192.168.250.253"],
            Some(forced),
        ));
        assert_eq!(p.dns, Some(vec![]));
        let p = plan_adapter(&record(DnsSource::Dhcp, &["192.0.2.53"], Some(forced)));
        assert_eq!(p.dns, Some(vec![]));
        let p = plan_adapter(&record(DnsSource::Unknown, &["192.0.2.53"], Some(forced)));
        assert_eq!(p.dns, Some(vec![]));
        assert_eq!(
            plan_adapter(&record(DnsSource::Static, &["192.0.2.53"], None)).dns,
            None
        );
        assert_eq!(
            plan_adapter(&record(DnsSource::Static, &["192.0.2.53"], Some(&[]))).dns,
            None
        );
        let mut cellular = record(DnsSource::Dhcp, &[], None);
        cellular.forced_ipv6_off = false;
        assert!(!plan_adapter(&cellular).enable_ipv6);
        let mut was_off = record(DnsSource::Dhcp, &[], None);
        was_off.ipv6_enabled = false;
        assert!(!plan_adapter(&was_off).enable_ipv6);
    }

    /// Only a list still pinned by the old app is rewritten; the heuristic (no journal) is
    /// the same rule with an empty target and nothing forced.
    #[test]
    fn dns_only_while_still_pinned() {
        let forced: Vec<IpAddr> = vec!["192.168.250.254".parse().unwrap()];
        let target = [v4("192.0.2.53")];
        assert_eq!(
            dns_action(&target, &forced, &[v4("192.168.250.254")]),
            DnsAction::Set
        );
        assert_eq!(dns_action(&target, &forced, &target), DnsAction::Nothing);
        assert_eq!(dns_action(&target, &forced, &[]), DnsAction::Changed);
        assert_eq!(
            dns_action(&target, &forced, &[v4("1.1.1.1")]),
            DnsAction::Changed
        );
        assert_eq!(
            dns_action(&target, &forced, &[v4("192.168.250.254"), v4("1.1.1.1")]),
            DnsAction::Changed
        );
        assert_eq!(
            dns_action(&[], &[], &[v4("192.168.250.253"), v4("192.168.250.254")]),
            DnsAction::Set
        );
        assert_eq!(dns_action(&[], &[], &[]), DnsAction::Nothing);
        assert_eq!(
            dns_action(&[], &[], &[v4("192.168.1.1")]),
            DnsAction::Changed
        );
    }

    #[test]
    fn unreadable_adapter_keeps_the_journal_and_does_not_strand_a_neighbor() {
        let unreadable = record(DnsSource::Dhcp, &[], None);
        let mut gone = unreadable.clone();
        gone.guid = GUID::from_u128(2);
        gone.alias = "Removed".into();
        let mut live = unreadable.clone();
        live.guid = GUID::from_u128(3);
        live.alias = "Live".into();
        let journal = AdapterJournal {
            adapters: vec![unreadable, gone, live],
            transition: Transition::default(),
            smart_name_resolution: None,
            parallel_a_aaaa: None,
            skipped: Vec::new(),
        };
        let mut restored = Vec::new();
        let mut reads = 0;
        let outcome = replay_with(
            &journal,
            || {
                reads += 1;
                match reads {
                    1 => Err("GetIfTable2 failed".into()),
                    2 => Ok(HashSet::from([GUID::from_u128(3)])),
                    _ => panic!("a successful table must be reused"),
                }
            },
            |_, row| restored.push(row.guid),
        );
        assert_eq!(restored, [GUID::from_u128(3)]);
        assert_eq!(outcome.record.outcome, Outcome::Failed);
        assert!(outcome.record.detail.contains("Removed: adapter gone"));
        assert!(!outcome.journal_done);

        let known = replay_with(&journal, || Ok(HashSet::new()), |_, _| panic!("write"));
        assert_eq!(known.record.outcome, Outcome::Done);
        assert!(known.journal_done);
    }

    #[test]
    fn unlisted_tun_needs_a_successful_presence_check_to_discard_the_journal() {
        for (presence, expected, journal_done) in [
            (Err("GetIfTable2 failed".into()), Outcome::Failed, false),
            (Ok(true), Outcome::Skipped, false),
            (Ok(false), Outcome::Done, true),
        ] {
            let result = tun_presence("old", None, || presence);
            assert_eq!(result.record.outcome, expected);
            assert_eq!(result.journal_done, journal_done);
        }
        let disabled = tun_presence("old", Some(AdapterStatus::Disabled), || panic!("read"));
        assert_eq!(disabled.record.outcome, Outcome::Skipped);
        assert!(!disabled.journal_done);
        let inactive = tun_presence("old", Some(AdapterStatus::NotPresent), || panic!("read"));
        assert_eq!(inactive.record.outcome, Outcome::Skipped);
        assert!(!inactive.journal_done);
        let enabled = tun_presence("old", Some(AdapterStatus::Up), || panic!("read"));
        assert_eq!(enabled.record.outcome, Outcome::Done);
        assert!(enabled.journal_done);
    }

    #[test]
    fn transition_states_are_reported_not_restored() {
        assert_eq!(transition_note(&Transition::default()), None);
        let t = Transition {
            teredo: Some("client".into()),
            six_to_four: None,
            isatap: Some("default".into()),
        };
        let note = transition_note(&t).unwrap();
        assert!(note.contains("teredo=client") && note.contains("isatap=default"));
    }
}
