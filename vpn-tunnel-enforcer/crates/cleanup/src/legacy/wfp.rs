//! The old app's persistent WFP IPv6 policy (spec §2.4, §6.6 step 4): every filter in the
//! legacy sublayer on its three layers, whatever its shape (the old helper refused to touch
//! filters it did not recognise, so a damaged policy could never be removed before), then the
//! sublayer itself. Both operations require the old key AND display name.
use vpnte_winnet::wfp::{Engine, LEGACY_IPV6_SUBLAYER, Layer, ListQuery, WfpError};

use super::report::{Outcome, StepId, StepRecord};

/// Display name the old helper gave its sublayer.
pub(crate) const LEGACY_SUBLAYER_NAME: &str = "VPNTE.IPv6.v1";
const LAYERS: [Layer; 3] = [Layer::Connect6, Layer::Accept6, Layer::OutboundIpPacket6];

/// The legacy GUID alone, without its historical name, is not an ownership proof.
pub(super) fn pending() -> Option<bool> {
    match Engine::open_persistent()
        .ok()?
        .sublayer(&LEGACY_IPV6_SUBLAYER)
        .ok()?
    {
        None => Some(false),
        Some(layer) if layer.name == LEGACY_SUBLAYER_NAME => Some(true),
        Some(_) => None,
    }
}

enum Cleanup<T> {
    Absent,
    Foreign,
    Applied(T),
}

/// Called inside each BFE transaction: the layer can be replaced between the
/// filter pass and the separate sublayer removal.
fn if_legacy<T>(
    name: Option<&str>,
    edit: impl FnOnce() -> Result<T, WfpError>,
) -> Result<Cleanup<T>, WfpError> {
    match name {
        None => Ok(Cleanup::Absent),
        Some(LEGACY_SUBLAYER_NAME) => edit().map(Cleanup::Applied),
        Some(_) => Ok(Cleanup::Foreign),
    }
}

fn remove_filters(e: &Engine) -> Result<usize, WfpError> {
    let mut deleted = 0;
    for layer in LAYERS {
        for filter in e.list(&ListQuery {
            layer,
            provider: None,
        })? {
            if filter.sublayer == LEGACY_IPV6_SUBLAYER {
                e.delete(filter.id)?;
                deleted += 1;
            }
        }
    }
    Ok(deleted)
}

/// Step 4 (needs elevation). Filters go in one transaction; the sublayer separately, so a
/// sublayer still referenced elsewhere does not keep the filters alive.
pub(crate) fn clean() -> StepRecord {
    let step = StepId::LegacyWfp;
    let engine = match Engine::open_persistent() {
        Ok(engine) => engine,
        Err(e) => return StepRecord::new(step, Outcome::Failed, format!("BFE unavailable: {e}")),
    };
    let filters = engine.transaction(|e| {
        let layer = e.sublayer(&LEGACY_IPV6_SUBLAYER)?;
        if_legacy(layer.as_ref().map(|s| s.name.as_str()), || {
            remove_filters(e)
        })
    });
    let deleted = match filters {
        Ok(Cleanup::Applied(n)) => n,
        Ok(Cleanup::Absent) => return StepRecord::new(step, Outcome::Done, "no legacy sublayer"),
        Ok(Cleanup::Foreign) => {
            return StepRecord::new(step, Outcome::Skipped, "foreign sublayer and filters kept");
        }
        Err(e) => {
            return StepRecord::new(step, Outcome::Failed, format!("filters not removed: {e}"));
        }
    };
    let sublayer = engine.transaction(|e| {
        let layer = e.sublayer(&LEGACY_IPV6_SUBLAYER)?;
        if_legacy(layer.as_ref().map(|s| s.name.as_str()), || {
            e.delete_sublayer(&LEGACY_IPV6_SUBLAYER)
        })
    });
    let filters = format!("{deleted} legacy IPv6 filters removed");
    match sublayer {
        Ok(Cleanup::Absent) => StepRecord::new(
            step,
            Outcome::Done,
            format!("{filters}; no legacy sublayer"),
        )
        .changed(deleted > 0),
        Ok(Cleanup::Applied(())) => {
            StepRecord::new(step, Outcome::Done, format!("{filters}; sublayer removed"))
                .changed(true)
        }
        Ok(Cleanup::Foreign) => {
            let detail = format!("{filters}; sublayer with a foreign name kept");
            StepRecord::new(step, Outcome::Skipped, detail).changed(deleted > 0)
        }
        Err(e) => StepRecord::new(step, Outcome::Failed, format!("{filters}; sublayer: {e}"))
            .changed(deleted > 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AT-02-003: a matching key alone never authorizes enumerating or
    /// deleting filters, including when the name changes between passes.
    #[test]
    fn only_the_named_legacy_sublayer_can_be_edited() {
        let mut edits = 0;
        let mut edit = || {
            edits += 1;
            Ok(edits)
        };
        assert!(matches!(if_legacy(None, &mut edit), Ok(Cleanup::Absent)));
        assert!(matches!(
            if_legacy(Some("Other vendor"), &mut edit),
            Ok(Cleanup::Foreign)
        ));
        assert!(matches!(
            if_legacy(Some("VPNTE.IPv6.v1"), &mut edit),
            Ok(Cleanup::Applied(1))
        ));
        assert!(matches!(
            if_legacy(Some("VPNTE.IPv6.v10"), edit),
            Ok(Cleanup::Foreign)
        ));
        assert_eq!(edits, 1);
    }

    /// Acts on this machine: deletes only objects in the old app's sublayer (normally none).
    #[test]
    #[ignore = "needs elevation"]
    fn elevated_removes_the_legacy_policy() {
        let record = clean();
        assert_ne!(record.outcome, Outcome::Failed, "{}", record.detail);
    }
}
