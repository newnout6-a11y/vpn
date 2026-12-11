# Only for the one-shot GitHub-hosted Server 2025 job. No installer, SCM
# changes, Wintun, firewall profile changes, user sessions or external peers.
[CmdletBinding()]
param([switch] $SelfTest)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/libtest.ps1"

# ! = explicitly ignored due to ACLs/WFP. Do not select by substring, and
# never run all ignored cases here (some of them intentionally use the internet).
$cases = [ordered]@{
    'vpnte-core' = @(
        'dpapi::tests::round_trip_and_entropy'
        'legacy::tests::reading_the_legacy_dir_changes_nothing'
        'net::route::tests::socks_route_end_to_end'
        'net::route::tests::http_route_sends_proxy_authorization'
    )
    'vpnte-probes' = @(
        'live_stages::net::tests::bound_connect_reaches_loopback'
        'live_stages::net::tests::refused_port_reports_econnrefused'
        'ping::tests::loopback_target_is_reached_by_tcp'
        'netmode::tests::quic_probe_on_loopback'
        'netmode::tests::stun_probe_on_loopback'
        'netmode::tests::dns_canary_states'
        'speedtest::tests::review::oversized_upload_replies_do_not_discard_the_download'
        'speedtest::tests::review::oversized_latency_replies_fall_back_without_samples'
        'speedtest::tests::review::bounded_latency_replies_still_warm_the_connection'
    )
    'vpnte-update' = @(
        'check::tests::failures_retry_after_one_then_three_hours'
        'check::tests::the_checker_follows_the_schedule'
        'dirs::tests::an_overridden_data_root_keeps_local_files_inside'
        'download::tests::a_download_is_verified_and_held'
        'download::tests::a_dropped_transfer_resumes'
        'download::tests::names_stay_inside_the_folder'
        'download::tests::too_large_and_wrong_bytes_move_on'
        'feed::tests::only_a_trusted_signature_over_the_exact_bytes_verifies'
        'feed::tests::schema_and_format_are_checked_after_the_signature'
        'feed::tests::the_documented_layout_parses'
        'fetch::tests::a_frozen_mirror_gives_way_after_the_head_start'
        'fetch::tests::an_old_feed_is_stale'
        'fetch::tests::an_older_seq_is_skipped'
        'fetch::tests::ended_mirrors_hand_over_at_once'
        'fetch::tests::the_first_verified_fresh_feed_wins'
        'pending::tests::only_the_current_cached_installer_is_swept'
        'pending::tests::pending_tells_success_from_failure'
        'policy::tests::bundled_versions_come_from_the_manifest'
        'policy::tests::engine_ranges_start_at_the_bundled_versions'
        'policy::tests::feed_bases_avoid_the_api_host'
        'policy::tests::placeholder_keys_mean_no_channel'
        'store::tests::a_changed_member_is_refused'
        'store::tests::a_corrupt_index_blocks_writes_but_not_the_bundled_fallback'
        'store::tests::a_failed_trial_goes_back'
        'store::tests::a_held_feed_or_index_is_retried_without_destroying_the_installation'
        'store::tests::a_late_check_does_not_override_a_manual_revert'
        'store::tests::a_refused_retry_keeps_the_active_and_previous_copies'
        'store::tests::an_install_switches_the_engine_on_trial'
        'store::tests::any_refusal_installs_nothing'
        'store::tests::cleanup_does_not_erase_versions_when_the_store_index_cannot_be_read'
        'store::tests::pruning_only_reclaims_version_directories_of_known_engines'
        'store::tests::reverting_by_hand'
        'store::tests::the_service_store_takes_the_bundled_version_from_the_feed'
        'store::tests::the_trial_counter_never_wraps_around'
        'store::tests::versions_outside_the_range_are_refused'
        'version::tests::ranges_are_and_joined_comparators'
        'version::tests::serde_uses_the_text_forms'
        'version::tests::versions_parse_and_order_numerically'
    )
    'vpnte-tunnel' = @(
        'lifecycle::tests::joint::release_failure_is_not_a_clean_disconnect_and_can_be_retried'
        'lifecycle::tests::lane::incomplete_stop_receipt_with_clean_status_requires_a_retry'
    )
    'vpnte-app' = @(
        'import::tests::pending_preferences_survive_bootstrap_then_import'
        'import::tests::a_real_edit_while_waiting_does_not_authorize_discard'
        'import::tests::held_group_store_never_publishes_incomplete_profiles'
        'import::tests::a_new_receipt_refuses_changed_or_partial_sources'
        'api_maintenance::tests::flows::old_data_directory_is_removed_only_when_safe'
        'svc_core::tests::first_start_defaults_to_soft_unless_elevated'
        'svc_core::tests::protection_doc_round_trips_and_keeps_unknown_keys'
        'import::tests::encrypted_install_imports_once_and_leaves_the_old_dir_alone'
        'import::tests::unelevated_import_uses_soft_and_keeps_strict'
        'import::tests::existing_new_documents_are_kept'
        'import::tests::a_held_old_file_is_retried_at_the_next_start'
        'import::tests::old_direct_input_is_imported_without_network'
    )
    'vpnte-service' = @(
        'proto::wire::tests::session_endpoints_are_not_serialized_for_a_non_owner'
        'proto::wire::tests::same_owner_keeps_the_complete_session_status'
        'host::tests::access::status_stream_and_request_follow_the_same_owner'
        'host::tests::access::a_failed_foreign_stop_preserves_ownership_and_releases_the_slot'
        'host::tests::access::last_leave_retries_an_unproven_process_exit_before_removing_protection'
        'host::tests::selftest::a_test_older_than_the_current_run_is_not_its_result'
        'host::tests::resume::only_a_committed_switch_updates_takeover_and_resume'
        'host::tests::access::the_last_fault_goes_only_to_the_user_who_started_the_session'
        'host::tests::a_dropped_connection_keeps_the_session_for_its_user'
        'host::tests::another_user_ends_a_kept_session_first'
        'host::tests::a_last_leave_whose_filters_stay_keeps_the_service'
        '!sddl::tests::elevated_the_private_folder_grants_users_nothing'
        '!sddl::tests::elevated_installed_files_pass_the_trusted_folder_check'
        '!paths::tests::elevated_the_engine_logs_are_private_and_repaired_in_place'
    )
    'vpnte-winnet' = @(
        'adapters::route::tests::live_routes'
        'counters::tests::reads_the_loopback_and_reports_missing_interfaces'
        'single_instance::tests::a_second_launch_hands_over_its_link'
        '!wfp::backend::tests::elevated_real_backend_round_trip'
    )
}

$seen = [Collections.Generic.HashSet[string]]::new()
foreach ($package in $cases.Keys) {
    foreach ($name in $cases[$package]) {
        if ($name -cnotmatch '^!?[a-z0-9_]+(?:::[a-z0-9_]+)+$' -or
            -not $seen.Add($package + '/' + $name.TrimStart('!'))) { throw 'Invalid or duplicate test selector' }
    }
}
if ($SelfTest) {
    $pass = "test x::case ... ok`r`ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 19 filtered out; finished in 0.01s`r`n"
    Assert-OnePass 'x::case' $pass '' 0
    foreach ($out in @('', $pass.Replace('x::case','x::other'), $pass.Replace('1 passed','0 passed'),
                      $pass.Replace('0 ignored','1 ignored'), ("skipped: existing provider`n" + $pass), ($pass + $pass))) {
        try { Assert-OnePass 'x::case' $out '' 0 } catch { continue }
        throw 'Accepted non-passing test output'
    }
    Write-Host "Parser checks passed. $($seen.Count) selectors. No product tests run."
    return
}

if (-not $IsWindows -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -cne 'newnout6-a11y/vpn' -or
    $env:GITHUB_ACTIONS -cne 'true' -or $env:GITHUB_EVENT_NAME -cne 'pull_request' -or
    $env:CARGO_NET_OFFLINE -ne 'true' -or $env:VPNTE_LAN_TESTS -or $env:VPNTE_WINDOWS_LAB) {
    throw 'Only the reviewed disposable hosted Windows job is supported'
}
$os = Get-CimInstance Win32_OperatingSystem
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($os.ProductType -ne 3 -or [int]$os.BuildNumber -ne 26100 -or
    -not [Environment]::Is64BitProcess -or
    -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Requires an already elevated Windows Server 2025 VM'
}
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:RUNNER_TEMP))
$buildDir = Join-Path $env:RUNNER_TEMP 'native-target'
if ($drive.DriveFormat -ne 'NTFS' -or $drive.AvailableFreeSpace -lt 8GB -or
    $env:CARGO_TARGET_DIR -ne $buildDir -or (Test-Path -LiteralPath $buildDir)) {
    throw 'Fresh NTFS build directory required'
}

. "$PSScriptRoot/snapshot.ps1"
Assert-Pristine
Write-Host "Windows build=$($os.BuildNumber); temp=NTFS; compiler=$(rustc -V); exact cases=$($seen.Count)"
$artifacts = Build-LabTests @($cases.Keys)
$work = Join-Path $env:RUNNER_TEMP ('lab-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
$before = Get-NetworkFingerprint
Write-Host "BEFORE routes/dns/firewall-profiles=$before"
$count = 0
try {
    foreach ($package in $cases.Keys) {
        $artifact = $artifacts[$package.Replace('-', '_')]
        foreach ($selector in $cases[$package]) {
            Assert-LabBinary $artifact
            $name = $selector.TrimStart('!')
            Write-Host "RUN $package $name"
            Invoke-LabCase $artifact.Path $name $work $selector.StartsWith('!')
            $count++
        }
    }
} finally {
    $after = Get-NetworkFingerprint
    Write-Host "AFTER routes/dns/firewall-profiles=$after"
    Assert-Pristine
    if ($before -cne $after) { throw 'Network snapshot changed' }
}
if ($count -ne $seen.Count) { throw 'Incomplete Windows run' }
Write-Host "EXACTLY $count passed. No Wintun/SCM/desktop execution in this job."
