//! Domain-rule hit counters from the engine's connection list (Clash API `/connections`).
//!
//! A hit means "a connection of this session whose host matches the rule's pattern and that
//! the engine routed the way the rule says" — not "connections this rule routed": process and
//! private-address rules run first. sing-box's own rule strings are not used as keys: they are
//! truncated after three items and their format changes between versions.
use std::collections::{BTreeMap, HashSet};

use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::domain::{DomainAction, DomainPattern, DomainRule, first_match};
use crate::tags::{DIRECT_OUT, PROXY_OUT};

mod index;
pub use index::RuleIndex;

/// Equality token for the exact ordered domain rules of a running configuration.
/// Compare in memory only, before attributing a snapshot. This is not a credential
/// or an anonymized string to log. Empty rule sets cannot collect hits.
pub fn rule_set_digest(rules: &[DomainRule]) -> Option<[u8; 32]> {
    if rules.is_empty() {
        return None;
    }
    // Fixed-width lengths and explicit tags: no platform, serde or enum-layout
    // dependency. Hash fields directly; avoid allocating a second copy of the list.
    fn field(hash: &mut Sha256, data: &[u8]) {
        hash.update((data.len() as u64).to_be_bytes());
        hash.update(data);
    }
    let mut hash = Sha256::new();
    hash.update(b"vpnte:domain-hits:v1\0");
    for rule in rules {
        field(&mut hash, rule.id.as_bytes());
        let action: &[u8] = match rule.action {
            DomainAction::Vpn => b"vpn",
            DomainAction::Direct => b"direct",
            DomainAction::Block => b"block",
        };
        field(&mut hash, action);
        let (kind, text) = match &rule.pattern {
            DomainPattern::Exact(s) => (0_u8, s),
            DomainPattern::Subdomains(s) => (1, s),
            DomainPattern::Keyword(s) => (2, s),
        };
        hash.update((1 + text.len() as u64).to_be_bytes());
        hash.update([kind]);
        hash.update(text.as_bytes());
    }
    Some(hash.finalize().into())
}

/// One connection of a `/connections` poll.
#[derive(Debug, Clone, Copy)]
pub struct ConnSample<'a> {
    /// Clash connection id.
    pub id: &'a str,
    /// `metadata.host` (sniffed or requested domain; may be empty).
    pub host: &'a str,
    /// `rule` (`final` when no rule matched).
    pub rule: &'a str,
    /// `chains`; the last element is the outbound the matching rule chose.
    pub chains: &'a [String],
}

/// The rule a connection is counted for: the first user rule matching its host, when the
/// engine's decision agrees with that rule's action.
pub fn attribute(rules: &[DomainRule], conn: &ConnSample) -> Option<Uuid> {
    attribute_with(conn, |host| {
        first_match(rules, host).map(|r| (r.id, r.action))
    })
}

fn attribute_with(
    conn: &ConnSample,
    select: impl FnOnce(&str) -> Option<(Uuid, DomainAction)>,
) -> Option<Uuid> {
    let decision = conn.rule.trim();
    if conn.id.trim().is_empty() || decision.is_empty() || decision.eq_ignore_ascii_case("final") {
        return None;
    }
    let (id, action) = select(conn.host)?;
    let outbound = conn.chains.last().map(String::as_str);
    let agrees = match action {
        DomainAction::Direct => outbound == Some(DIRECT_OUT),
        DomainAction::Vpn => outbound == Some(PROXY_OUT),
        // A rejected connection is probably never listed; if it is, it has no outbound.
        DomainAction::Block => {
            let action = decision
                .rsplit_once("=>")
                .map_or(decision, |(_, action)| action.trim());
            outbound.is_none() && (action == "reject" || action.starts_with("reject("))
        }
    };
    agrees.then_some(id)
}

/// Counts each connection once across polls and accumulates hits until they are flushed
/// into the document (`RulesDoc::add_hits`, at most every 30 s and on exit).
#[derive(Debug, Default)]
pub struct HitTracker {
    seen: HashSet<String>,
    pending: BTreeMap<Uuid, u64>,
}

impl HitTracker {
    /// One poll: new connection ids are attributed; ids no longer listed are forgotten, so
    /// memory follows the live connection count. With no rules nothing is recorded.
    pub fn observe<'a>(
        &mut self,
        rules: &[DomainRule],
        poll: impl IntoIterator<Item = ConnSample<'a>>,
    ) {
        self.observe_with(poll, |conn| attribute(rules, conn));
    }

    /// Attribute against a cached, immutable index of the same active rules.
    /// No snapshot history is added to the index. ID tracking and verified
    /// outbound decisions are shared with the slice-based API.
    pub fn observe_indexed<'a>(
        &mut self,
        rules: &RuleIndex,
        poll: impl IntoIterator<Item = ConnSample<'a>>,
    ) {
        self.observe_with(poll, |conn| attribute_with(conn, |host| rules.select(host)));
    }

    fn observe_with<'a>(
        &mut self,
        poll: impl IntoIterator<Item = ConnSample<'a>>,
        decide: impl Fn(&ConnSample) -> Option<Uuid>,
    ) {
        let mut live = HashSet::new();
        for conn in poll {
            if conn.id.trim().is_empty() || live.contains(conn.id) {
                continue;
            }
            // Move existing IDs across polls without cloning every live string.
            if let Some(known) = self.seen.take(conn.id) {
                live.insert(known);
                continue;
            }
            // A new connection can gain a host/decision on a subsequent tick.
            if conn.rule.trim().is_empty() || conn.host.trim().is_empty() {
                continue;
            }
            live.insert(conn.id.to_owned());
            if let Some(id) = decide(&conn) {
                let count = self.pending.entry(id).or_default();
                *count = count.saturating_add(1);
            }
        }
        self.seen = live;
    }

    /// The hits counted since the last call.
    pub fn take(&mut self) -> BTreeMap<Uuid, u64> {
        std::mem::take(&mut self.pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(p: &str, action: DomainAction) -> DomainRule {
        DomainRule::new(DomainPattern::parse(p).unwrap(), action)
    }

    fn conn<'a>(id: &'a str, host: &'a str, chains: &'a [String]) -> ConnSample<'a> {
        ConnSample {
            id,
            host,
            rule: "domain=x => route(proxy-out)",
            chains,
        }
    }

    #[test]
    fn snapshot_digest_tracks_order_id_action_and_pattern() {
        assert_eq!(rule_set_digest(&[]), None);
        let mut rules = [
            rule("one.example", DomainAction::Vpn),
            rule("*.two.example", DomainAction::Direct),
        ];
        rules[0].id = Uuid::from_u128(1);
        rules[1].id = Uuid::from_u128(2);
        let digest = rule_set_digest(&rules).unwrap();
        assert_eq!(
            hex::encode(digest),
            "014d1c8a63d4742a7d0ce6859823486a3b3d7c666e9e9e1dc8e343c19f9d30bc"
        );
        assert_eq!(rule_set_digest(&rules.clone()), Some(digest));
        assert_ne!(rule_set_digest(&rules[..1]), Some(digest));
        let changes: [fn(&mut [DomainRule; 2]); 6] = [
            |r| r.swap(0, 1),
            |r| r[1].id = Uuid::from_u128(3),
            |r| r[1].action = DomainAction::Block,
            |r| r[0].pattern = DomainPattern::parse("different.example").unwrap(),
            |r| r[0].pattern = DomainPattern::parse("*.one.example").unwrap(),
            |r| r[0].pattern = DomainPattern::parse("~one.example").unwrap(),
        ];
        for (index, change) in changes.iter().enumerate() {
            let mut other = rules.clone();
            change(&mut other);
            assert_ne!(rule_set_digest(&other), Some(digest), "change {index}");
        }
    }

    /// AT-06-003 / F-011 (domainRoutingHits.test.ts): first matching rule per host, each
    /// connection id counted once across polls.
    #[test]
    fn hits_vectors() {
        let proxy = vec!["vpnte-upstream-a".to_owned(), "proxy-out".to_owned()];
        let mut t = HitTracker::default();
        t.observe(&[], [conn("c0", "cdn.hits.example", &proxy)]);
        assert!(t.take().is_empty());
        let exact = rule("cdn.hits.example", DomainAction::Vpn);
        let wild = rule("*.hits.example", DomainAction::Vpn);
        let rules = [exact.clone(), wild.clone()];
        t.observe(
            &rules,
            [
                conn("c1", "cdn.hits.example", &proxy),
                conn("c2", "img.hits.example", &proxy),
                conn("c3", "img.hits.example", &proxy),
                conn("c4", "unrelated.example", &proxy),
            ],
        );
        assert_eq!(t.take(), BTreeMap::from([(exact.id, 1), (wild.id, 2)]));
        t.observe(&rules, [conn("c1", "cdn.hits.example", &proxy)]);
        t.observe(
            &rules,
            [
                conn("c1", "cdn.hits.example", &proxy),
                conn("c5", "cdn.hits.example", &proxy),
            ],
        );
        assert_eq!(t.take(), BTreeMap::from([(exact.id, 1)]));
    }

    /// B-DR-6: a connection another rule sent elsewhere, or `final`, is not counted.
    #[test]
    fn engine_decision_must_agree() {
        let direct = vec!["direct-out".to_owned()];
        let proxy = vec!["proxy-out".to_owned()];
        let r = rule("example.com", DomainAction::Direct);
        let rules = [r.clone()];
        assert_eq!(
            attribute(&rules, &conn("a", "www.example.com", &direct)),
            Some(r.id)
        );
        assert_eq!(
            attribute(&rules, &conn("a", "www.example.com", &proxy)),
            None
        );
        let fin = ConnSample {
            rule: "final",
            ..conn("a", "www.example.com", &direct)
        };
        assert_eq!(attribute(&rules, &fin), None);
        let blocked = rule("ads.example", DomainAction::Block);
        let rej = ConnSample {
            rule: "domain=ads.example => reject",
            ..conn("b", "ads.example", &[])
        };
        assert_eq!(
            attribute(std::slice::from_ref(&blocked), &rej),
            Some(blocked.id)
        );
    }

    #[test]
    fn missing_rule_is_not_a_decision_or_a_new_id() {
        let rule = rule("example.com", DomainAction::Vpn);
        let rules = std::slice::from_ref(&rule);
        let chain = [PROXY_OUT.to_owned()];
        let good = conn("id", "example.com", &chain);
        let unknown = ConnSample { rule: " ", ..good };
        let mut tracker = HitTracker::default();
        for item in [unknown, good, unknown, good] {
            tracker.observe(rules, [item]);
        }
        assert_eq!(tracker.take(), BTreeMap::from([(rule.id, 1)]));
        assert_eq!(attribute(rules, &unknown), None);
        let blocked = [DomainRule::new(
            DomainPattern::parse("example.com").unwrap(),
            DomainAction::Block,
        )];
        let routed = ConnSample {
            rule: "domain=reject.example.com => route(proxy-out)",
            ..good
        };
        assert_eq!(attribute(&blocked, &routed), None);
    }

    #[test]
    fn one_hit_per_nonempty_id_even_with_duplicates_in_one_poll() {
        let rule = DomainRule::new(
            DomainPattern::parse("example.com").unwrap(),
            DomainAction::Vpn,
        );
        let mut tracker = HitTracker::default();
        let chain = [PROXY_OUT.to_owned()];
        let sample = |id| ConnSample {
            id,
            host: "cdn.example.com",
            rule: "domain",
            chains: &chain,
        };
        let rules = std::slice::from_ref(&rule);
        tracker.observe(rules, [sample("a"), sample("a"), sample(""), sample("b")]);
        assert_eq!(tracker.take(), BTreeMap::from([(rule.id, 2)]));
        tracker.observe(rules, [sample("b"), sample("b")]);
        assert!(tracker.take().is_empty());
    }
}
