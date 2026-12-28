# Read-only checks used by both disposable Windows runners.
function Assert-Pristine([switch] $AfterSmoke) {
    if (Get-CimInstance Win32_Service -Filter "Name='VpnTunnelEnforcerService'") {
        throw 'Unexpected VPNTE service'
    }
    foreach ($root in @($env:APPDATA,$env:LOCALAPPDATA,$env:ProgramFiles,$env:ProgramData)) {
        foreach ($leaf in @('VPN Tunnel Enforcer','VPN Tunnel Enforcer Service','vpn-tunnel-enforcer','Programs\VPN Tunnel Enforcer')) {
            # The elevated --smoke backend may ignore folder overrides. The
            # uninstaller deliberately preserves the new user's own data.
            if ($AfterSmoke -and $leaf -ceq 'VPN Tunnel Enforcer' -and
                $root -in @($env:APPDATA,$env:LOCALAPPDATA)) { continue }
            if (Test-Path -LiteralPath (Join-Path $root $leaf)) { throw 'Unexpected VPNTE state' }
        }
    }
}

function Get-NetworkFingerprint {
    $records = @(
        Get-NetRoute -PolicyStore ActiveStore | ForEach-Object {
            "R/$($_.InterfaceIndex)/$($_.DestinationPrefix)/$($_.NextHop)/$($_.RouteMetric)"
        }
        Get-DnsClientServerAddress | ForEach-Object {
            "D/$($_.InterfaceIndex)/$($_.AddressFamily)/$($_.ServerAddresses -join ',')"
        }
        Get-NetFirewallProfile | ForEach-Object {
            "F/$($_.Name)/$($_.Enabled)/$($_.DefaultInboundAction)/$($_.DefaultOutboundAction)"
        }
    ) | Sort-Object
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($records -join "`n"))))
}
