//! Probe results: key health, classifier verdicts, verified countries (with the selection
//! generation guard) and the memory-only pings.
use std::collections::HashMap;

use vpnte_base::AppResult;
use vpnte_base::types::now_ms;
use vpnte_profiles::countries::Iso2;

use super::{HealthUpdate, Servers, ServersEvent, VerdictUpdate};
use crate::model::{
    ArchiveReason, CountrySource, HealthRecord, Ping, ProfileId, ServerRow, VerdictRecord,
    VerifiedCountry,
};

/// Rows keep their ID across subscription endpoint changes. Ping measures the transport,
/// not the account: compare the endpoint on read without decoding thousands of profiles.
pub(super) struct CachedPing {
    server: String,
    port: u16,
    protocol: String,
    ping: Ping,
}

impl CachedPing {
    pub(super) fn for_row(&self, row: &ServerRow) -> Option<Ping> {
        (!row.is_locked()
            && !row.archived_for(ArchiveReason::User)
            && row.port == self.port
            && row.protocol == self.protocol
            && row.server.eq_ignore_ascii_case(&self.server))
        .then_some(self.ping)
    }
}

impl Servers {
    /// Stores key-health verdicts (and the exit country of the trace). A row that was deleted,
    /// removed by the user or whose key changed while the probe ran is skipped on its own (S-13,
    /// servers §3.11), and an older record never replaces a newer one (a long list check lands
    /// after a later check of the same key, psmall-a2); returns how many landed.
    pub fn record_health(&self, updates: Vec<HealthUpdate>) -> AppResult<usize> {
        self.update(|doc| {
            let mut applied = 0;
            for update in &updates {
                let Some(row) = doc.row_mut(&update.id) else {
                    continue;
                };
                applied += usize::from(set_health(row, update));
            }
            Ok(applied)
        })
    }

    /// Apply one probe only if the health record observed when starting it is
    /// still current. Check under the same writer lock as the update; another
    /// result may have arrived even within the same millisecond. A stale
    /// result must not update the country or notify listeners either.
    pub fn record_health_if_unchanged(
        &self,
        update: HealthUpdate,
        previous: Option<HealthRecord>,
    ) -> AppResult<bool> {
        self.update(|doc| {
            Ok(doc
                .row_mut(&update.id)
                .is_some_and(|row| row.health == previous && set_health(row, &update)))
        })
    }

    /// Stores classifier verdicts (frozen, IP ban, …) beside the health records, with the same
    /// per-row guards as [`Servers::record_health`]; an older verdict never replaces a newer one.
    /// Returns how many landed.
    pub fn record_verdicts(&self, updates: Vec<VerdictUpdate>) -> AppResult<usize> {
        self.update(|doc| {
            let mut applied = 0;
            for update in &updates {
                let Some(row) = doc.row_mut(&update.id) else {
                    continue;
                };
                if row.archived_for(ArchiveReason::User)
                    || row.identity() != Some(update.identity)
                    || row.verdict.is_some_and(|v| v.at > update.record.at)
                {
                    continue;
                }
                row.verdict = Some(update.record);
                applied += 1;
            }
            Ok(applied)
        })
    }

    /// The stored verdicts of every row that has one (the Servers page, the automation).
    pub fn verdicts(&self) -> HashMap<ProfileId, VerdictRecord> {
        self.store.read(|doc| {
            doc.profiles
                .iter()
                .filter_map(|r| r.verdict.map(|v| (r.id.clone(), v)))
                .collect()
        })
    }

    /// Stores a verified country unless the row holds better evidence (S-12). Exit evidence is
    /// also dropped when a selection happened since `expected_generation` was read (the tunnel may
    /// have moved to another server meanwhile); an entry-IP lookup does not depend on the
    /// selection (servers §3.9). Returns whether it was stored.
    pub fn record_country(
        &self,
        id: &ProfileId,
        country: VerifiedCountry,
        expected_generation: u64,
    ) -> AppResult<bool> {
        self.update(|doc| {
            if country.source != CountrySource::EntryIp
                && self.geo_generation() != expected_generation
            {
                return Ok(false);
            }
            Ok(doc.row_mut(id).is_some_and(|row| set_country(row, country)))
        })
    }

    /// Commits a manual entry-IP lookup only if the row still points at the queried host.
    /// The selection may have changed; the endpoint may not. Return the country actually
    /// displayed, since recent exit evidence takes precedence over a server's own location.
    pub fn record_entry_country(
        &self,
        id: &ProfileId,
        expected_server: &str,
        country: VerifiedCountry,
    ) -> AppResult<Option<Iso2>> {
        self.update(|doc| {
            let Some(row) = doc.row_mut(id) else {
                return Ok(None);
            };
            if country.source != CountrySource::EntryIp
                || !row.server.eq_ignore_ascii_case(expected_server)
            {
                return Ok(None);
            }
            set_country(row, country);
            Ok(row.display_country())
        })
    }

    /// Immediate result for the current row. Asynchronous probes must use
    /// [`Servers::record_ping_if_current`] with the identity they actually measured.
    pub fn record_ping(&self, id: &ProfileId, rtt_ms: Option<u32>) {
        if let Some(identity) = self.store.read(|doc| doc.row(id)?.identity()) {
            self.record_ping_if_current(id, identity, rtt_ms);
        }
    }

    /// Commit only while the exact key still exists. Keep the document read lock through
    /// insertion so a late answer cannot overwrite a newer endpoint's cache entry.
    pub fn record_ping_if_current(
        &self,
        id: &ProfileId,
        identity: [u8; 16],
        rtt_ms: Option<u32>,
    ) -> bool {
        let accepted = self.store.read(|doc| {
            let Some(row) = doc.row(id) else {
                return false;
            };
            if row.archived_for(ArchiveReason::User) || row.identity() != Some(identity) {
                return false;
            }
            self.pings.lock().insert(
                id.clone(),
                CachedPing {
                    server: row.server.clone(),
                    port: row.port,
                    protocol: row.protocol.clone(),
                    ping: Ping {
                        rtt_ms,
                        at: now_ms(),
                    },
                },
            );
            true
        });
        if accepted {
            self.emit(ServersEvent::Ping(id.clone()));
        }
        accepted
    }
}

fn set_health(row: &mut ServerRow, update: &HealthUpdate) -> bool {
    if row.archived_for(ArchiveReason::User)
        || row.identity() != Some(update.identity)
        || row.health.is_some_and(|h| h.at > update.record.at)
    {
        return false;
    }
    row.health = Some(update.record);
    if let Some(country) = update.country {
        set_country(row, country);
    }
    true
}

fn set_country(row: &mut ServerRow, country: VerifiedCountry) -> bool {
    let better = row.country.is_none_or(|old| country.supersedes(&old));
    if better {
        row.country = Some(country);
    }
    better
}
