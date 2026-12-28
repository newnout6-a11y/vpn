//! A read-only view of one active rule snapshot for hit attribution. Not a
//! second routing engine: the same decision/chain checks run after selection.
use std::collections::{HashMap, HashSet};
use std::fmt;

use super::{DomainAction, DomainPattern, DomainRule, Uuid};
use crate::routing::domain::normalize_host;

#[derive(Clone, Copy)]
struct Candidate {
    priority: usize,
    id: Uuid,
    action: DomainAction,
}

#[derive(Default)]
struct Suffix {
    // A wildcard must not shadow the base name, even if it is listed first.
    apex: Option<Candidate>,
    child: Option<Candidate>,
}

/// Build once for a validated, active domain-rule list, then reuse across
/// polls. Owns only the first candidate per name/role or distinct keyword.
/// Exact and wildcard lookup uses the host's label boundaries; keywords keep
/// their ordered substring semantics, stopping at an earlier winning name.
#[derive(Default)]
pub struct RuleIndex {
    names: HashMap<Box<str>, Suffix>,
    keywords: Vec<(Box<str>, Candidate)>,
    longest_name: usize,
}

impl fmt::Debug for RuleIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleIndex")
            .field("names", &self.names.len())
            .field("keywords", &self.keywords.len())
            .finish()
    }
}

impl RuleIndex {
    /// Same priority as domain::first_match: blocks first, each group in
    /// input order. Exact patterns cover the apex AND all its subdomains.
    pub fn new(rules: &[DomainRule]) -> Self {
        let mut index = Self::default();
        let mut keywords = HashSet::new();
        let blocks = rules.iter().filter(|r| r.action == DomainAction::Block);
        let rest = rules.iter().filter(|r| r.action != DomainAction::Block);
        for (priority, rule) in blocks.chain(rest).enumerate() {
            let item = Candidate {
                priority,
                id: rule.id,
                action: rule.action,
            };
            match &rule.pattern {
                DomainPattern::Exact(name) | DomainPattern::Subdomains(name) => {
                    index.longest_name = index.longest_name.max(name.len());
                    let entry = index.names.entry(name.as_str().into()).or_default();
                    entry.child.get_or_insert(item);
                    if matches!(rule.pattern, DomainPattern::Exact(_)) {
                        entry.apex.get_or_insert(item);
                    }
                }
                DomainPattern::Keyword(text) if keywords.insert(text.as_str()) => {
                    index.keywords.push((text.as_str().into(), item));
                }
                DomainPattern::Keyword(_) => {}
            }
        }
        index
    }

    pub(super) fn select(&self, host: &str) -> Option<(Uuid, DomainAction)> {
        if self.names.is_empty() && self.keywords.is_empty() {
            return None;
        }
        let host = normalize_host(host);
        if host.is_empty() {
            return None;
        }
        let mut best = if host.len() <= self.longest_name {
            self.names.get(host.as_str()).and_then(|entry| entry.apex)
        } else {
            None
        };
        // Go from the right and stop once no remaining suffix can be a key.
        // Never hash a long host once for every dot in a malformed sample.
        for (at, _) in host.rmatch_indices('.') {
            let suffix = &host[at + 1..];
            if at == 0 || suffix.len() > self.longest_name {
                break;
            }
            if let Some(item) = self.names.get(suffix).and_then(|entry| entry.child)
                && best.is_none_or(|old| item.priority < old.priority)
            {
                best = Some(item);
            }
        }
        for (keyword, item) in &self.keywords {
            if best.is_some_and(|old| old.priority < item.priority) {
                break;
            }
            if host.contains(keyword.as_ref()) {
                return Some((item.id, item.action));
            }
        }
        best.map(|item| (item.id, item.action))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::domain::{MAX_RULES, first_match};
    use crate::routing::hits::{ConnSample, HitTracker};
    use crate::tags::PROXY_OUT;

    #[test]
    fn index_preserves_block_order_apex_wildcards_and_substrings() {
        use DomainAction::{Block, Direct, Vpn};
        let cases = [
            ("*.example", Direct),
            ("www.zone.example", Vpn),
            ("zone.example", Direct),
            ("*.zone.example", Vpn),
            ("~www", Vpn),
            ("zone.example", Block),
            ("*.zone.example", Block),
            ("~img", Block),
            ("~img", Vpn),
            ("~www", Direct),
            ("часы.рф", Direct),
            ("*.рф", Vpn),
        ];
        let mut rules: Vec<_> = cases
            .iter()
            .map(|(raw, action)| DomainRule::new(DomainPattern::parse(raw).unwrap(), *action))
            .collect();
        let oversize = format!("{}z.example", "a.".repeat(2048));
        let idn = DomainPattern::parse("часы.рф").unwrap().to_string();
        let hosts = [
            "example",
            "zone.example",
            "www.zone.example",
            "a.img.zone.example",
            "www",
            "wwW-IMG.invalid",
            " www.ZONE.EXAMPLE... ",
            "z.example",
            "example.invalid",
            ".example",
            "..example",
            "ü.example",
            "unrelated.invalid",
            "127.0.0.1",
            "",
            "  ",
            ".",
            &idn,
            &oversize,
        ];
        for _ in 0..rules.len() {
            rules.rotate_left(1);
            for end in 0..=rules.len() {
                let set = &rules[..end];
                let index = RuleIndex::new(set);
                for name in hosts {
                    let expected = first_match(set, name).map(|r| (r.id, r.action));
                    assert_eq!(index.select(name), expected, "{end}: {name}");
                }
            }
        }
    }

    #[test]
    fn indexed_and_linear_polls_keep_the_same_live_ids_and_counts() {
        let rules: Vec<_> = ["*.test.example", "~test", "blocked.example"]
            .iter()
            .enumerate()
            .map(|(i, raw)| {
                DomainRule::new(
                    DomainPattern::parse(raw).unwrap(),
                    if i == 2 {
                        DomainAction::Block
                    } else {
                        DomainAction::Vpn
                    },
                )
            })
            .collect();
        let index = RuleIndex::new(&rules);
        let chain = [PROXY_OUT.to_owned()];
        let first = ConnSample {
            id: "x",
            host: "a.test.example",
            rule: "domain",
            chains: &chain,
        };
        let empty = ConnSample { rule: "", ..first };
        let block = ConnSample {
            id: "y",
            host: "blocked.example",
            rule: "reject",
            chains: &[],
        };
        let final_rule = ConnSample {
            id: "z",
            rule: "final",
            ..first
        };
        let mut left = HitTracker::default();
        let mut right = HitTracker::default();
        for poll in [
            vec![empty, first, first, block, final_rule],
            vec![empty, block, first],
            vec![],
            vec![first, block, ConnSample { id: "", ..first }],
        ] {
            let expected: HashSet<_> = poll
                .iter()
                .filter(|c| !c.id.is_empty())
                .map(|c| c.id.to_owned())
                .collect();
            left.observe(&rules, poll.iter().copied());
            right.observe_indexed(&index, poll);
            assert_eq!(left.take(), right.take());
            assert_eq!(right.seen, expected);
        }
    }

    #[test]
    fn index_does_not_duplicate_patterns_or_keep_flow_data() {
        let mut repeated: Vec<_> = (0..MAX_RULES)
            .map(|n| {
                let pattern = ["example.test", "*.example.test", "~example"][n % 3];
                DomainRule::new(DomainPattern::parse(pattern).unwrap(), DomainAction::Direct)
            })
            .collect();
        let index = RuleIndex::new(&repeated);
        assert_eq!(index.names.len(), 1);
        assert_eq!(index.keywords.len(), 1);
        assert!(!format!("{index:?}").contains("example"));
        repeated.clear();
        assert!(index.select("example.test").is_some());
        // The index survives its source, but never stores incoming hosts or connection IDs.
        for n in 0..1000 {
            assert!(index.select(&format!("host{n}.example.test")).is_some());
        }
        assert_eq!(index.names.len(), 1);
        assert_eq!(index.keywords.len(), 1);
    }
}
