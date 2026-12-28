//! Adding what the user pasted (servers §3.1): keys go in as they are; a subscription URL is
//! fetched (a known one refreshes its group) and becomes a new group with the user's request
//! settings, the provider's controls and, when the first answer moved it, its new address.
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vpnte_base::types::{ClientDevice, Owner, now_ms};
use vpnte_base::{AppError, AppResult};
use vpnte_core::ops::{FeatureKind, RunOpts, Source};
use vpnte_profiles::model::ParseReport;
use vpnte_profiles::text;

use super::{AddOptions, AddOutcome, Fetched, RefreshCtx, import_resource};
use crate::common::source_with_origin;
use crate::model::GroupId;
use crate::parse;
use crate::store::{AddTarget, FirstFetch, NewSubscription, Servers};
use crate::subscription::{FetchRequest, stored_headers};

impl Servers {
    /// [`Servers::add_from_input_with`] into `into` as `device`, a new subscription group without
    /// the HWID or extra headers (the default of new groups).
    pub async fn add_from_input(
        self: &Arc<Self>,
        ctx: &RefreshCtx,
        input: &str,
        into: Option<GroupId>,
        device: ClientDevice,
        cancel: CancellationToken,
    ) -> AppResult<AddOutcome> {
        let options = AddOptions::new(into, device);
        self.add_from_input_with(ctx, input, options, cancel).await
    }

    /// Adds what the user pasted. A subscription URL (plain, or carried by a `happ://` /
    /// `mantaray://` link) is fetched as `options.device`: already known for that device -> that
    /// group is refreshed with its own settings; `into` a chosen group -> its keys are appended
    /// there; else a new subscription group with `send_hwid` and `headers` of `options`. Any other
    /// text is parsed for keys, added to `into` or the manual group.
    pub async fn add_from_input_with(
        self: &Arc<Self>,
        ctx: &RefreshCtx,
        input: &str,
        options: AddOptions,
        cancel: CancellationToken,
    ) -> AppResult<AddOutcome> {
        self.import_input(ctx, input, options, cancel, None)
            .await?
            .ok_or_else(AppError::cancelled)
    }

    /// Only a legacy import can yield None, if a new list won while the old one loaded.
    pub(super) async fn import_input(
        self: &Arc<Self>,
        ctx: &RefreshCtx,
        input: &str,
        options: AddOptions,
        cancel: CancellationToken,
        legacy_selected: Option<usize>,
    ) -> AppResult<Option<AddOutcome>> {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        let AddOptions {
            into,
            device,
            send_hwid,
            headers,
            from_link,
        } = options;
        let input = text::prepare(input, text::MAX_INPUT_BYTES)
            .map_err(|_| parse::too_large(text::MAX_INPUT_BYTES))?;
        // A deep link names an internet host (checked here, before any request); one that
        // names a public host is still checked by its addresses at the first request.
        let source = source_with_origin(input).map_err(|err| AppError::validation(err.msg()))?;
        if into.is_none()
            && let Some((url, wrapped)) = &source
            && let Some(group) = self.find_subscription(url, device)
        {
            if legacy_selected.is_some() {
                return Ok(None);
            }
            let report = self
                .refresh_with_origin(ctx, &group, Owner::Manual, cancel, from_link || *wrapped)
                .await?;
            return Ok(Some(AddOutcome::Refreshed { group, report }));
        }
        let resource = source.as_ref().map_or(input, |(url, _)| url.as_str());
        let opts = RunOpts {
            source: Source::Ui,
            resource: Some(import_resource(resource, device, into.as_ref()).into()),
            cancel: Some(cancel.clone()),
            timeout: Some(ctx.deadline),
            ..RunOpts::default()
        };
        let (servers, fetcher) = (self.clone(), ctx.fetcher.clone());
        let Some((url, wrapped)) = source else {
            let pasted = input.to_owned();
            return ctx
                .ops
                .run(FeatureKind::Import, opts, move |lease| async move {
                    // Parsing may outlive the caller, but it never writes. The operation retains
                    // its resource until the worker drains; only the live lease can commit.
                    let report = lease
                        .wait(async move {
                            tokio::task::spawn_blocking(move || parse::parse_text(&pasted)).await
                        })
                        .await?
                        .map_err(AppError::internal)?
                        .map_err(|_| parse::too_large(text::MAX_INPUT_BYTES))?;
                    if cancel.is_cancelled() {
                        return Err(AppError::cancelled());
                    }
                    if report.profiles.is_empty() {
                        return Err(parse::no_profiles(&report));
                    }
                    let target = AddTarget::Keys {
                        group: into,
                        device,
                    };
                    let added = lease.commit(|| {
                        servers.commit_import(report.profiles, target, false, None, legacy_selected)
                    })?;
                    Ok(added.map(|added| AddOutcome::Added {
                        report: added,
                        skipped: report.skipped,
                        providers: Vec::new(),
                    }))
                })
                .await;
        };
        let mut request = FetchRequest::new(url.clone(), device);
        request.send_hwid = send_hwid;
        request.headers = headers;
        request.from_link = from_link || wrapped;
        ctx.ops
            .run(FeatureKind::Import, opts, move |lease| async move {
                let fetched = match fetcher.fetch_request(&request, lease.token()).await {
                    Ok(fetched) => fetched,
                    Err(err) => {
                        let err = match err.outcome() {
                            Some(_) => err.for_group(send_hwid),
                            None => err.into(),
                        };
                        return Err(lease.assert_active().err().unwrap_or(err));
                    }
                };
                let partial = !fetched.complete();
                let Fetched {
                    report,
                    controls,
                    moved_to,
                    fallback,
                    providers,
                    agent,
                    route,
                    ..
                } = fetched;
                let ParseReport {
                    profiles,
                    skipped,
                    meta,
                } = report;
                // Keys fetched into another group keep the provider's hide-settings with them.
                let hidden = into.is_some() && controls.hides_settings();
                let target = match into {
                    Some(group) => AddTarget::Keys {
                        group: Some(group),
                        device,
                    },
                    None => AddTarget::Subscription(Box::new(NewSubscription {
                        moved_at: moved_to.as_ref().map(|_| now_ms()),
                        url: moved_to.unwrap_or(url),
                        device,
                        info: meta,
                        partial,
                        send_hwid,
                        headers: stored_headers(&request.headers),
                        controls,
                        fallback,
                    })),
                };
                let first = matches!(target, AddTarget::Subscription(_)).then_some(FirstFetch {
                    agent,
                    route,
                    from_link: request.from_link,
                });
                if cancel.is_cancelled() {
                    return Err(AppError::cancelled());
                }
                let added = lease.commit(|| {
                    servers.commit_import(profiles, target, hidden, first, legacy_selected)
                })?;
                Ok(added.map(|added| AddOutcome::Added {
                    report: added,
                    skipped,
                    providers,
                }))
            })
            .await
    }
}
