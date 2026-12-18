# A dedicated offline Windows 11 guest ONLY. This is not a host bootstrapper:
# no network setup, elevation, remote access, software download or VM creation.
[CmdletBinding()]
param(
    [switch] $DisposableIsolatedGuest,
    [ValidatePattern('^[0-9a-f]{40}$')] [string] $ReviewedCommit,
    [ValidatePattern('^[a-fA-F0-9]{64}$')] [string] $InstallerSha256
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$PSNativeCommandUseErrorActionPreference = $true

if (-not $IsWindows -or -not $DisposableIsolatedGuest -or
    -not $ReviewedCommit -or -not $InstallerSha256 -or $env:GITHUB_ACTIONS -or
    $env:COMPUTERNAME -cne 'VPNTE-LAB' -or $env:CI -cne 'true' -or
    $env:VPNTE_LAN_TESTS -or $env:VPNTE_WINDOWS_LAB -or $env:VPNTE_EXPORT_TEST_DISPOSABLE) {
    throw 'Only the prepared, disposable, offline Windows 11 guest is supported'
}
$os = Get-CimInstance Win32_OperatingSystem
$vm = Get-CimInstance Win32_ComputerSystem
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000 -or
    -not [Environment]::Is64BitProcess -or
    $vm.Manufacturer -notin @('Microsoft Corporation','QEMU') -or
    $vm.Model -notmatch '^(Virtual Machine|Standard PC.*)$' -or
    -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Expected an already elevated x64 task in a dedicated Windows 11 VM'
}

function Assert-IsolatedNic {
    # Conservative guard against a wrong guest. This does NOT prove the host's
    # virtual switch has no forwarding; that is mandatory external provisioning.
    $nics = @(Get-NetAdapter | Where-Object Status -eq 'Up')
    $v4 = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -ne '127.0.0.1')
    $v6 = @(Get-NetIPAddress -AddressFamily IPv6 | Where-Object { $_.IPAddress -notmatch '^(::1|fe80:.*)$' })
    $routes = @(Get-NetRoute -PolicyStore ActiveStore | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0'))
    if ($nics.Count -ne 1 -or $v4.Count -ne 1 -or $v6.Count -ne 0 -or
        $v4[0].IPAddress -ne '198.18.0.2' -or $v4[0].PrefixLength -ne 30 -or
        $v4[0].InterfaceIndex -ne $nics[0].ifIndex -or $routes.Count -ne 1 -or
        $routes[0].InterfaceIndex -ne $nics[0].ifIndex -or $routes[0].NextHop -ne '198.18.0.1') {
        throw 'Expected only the synthetic non-forwarding point-to-point NIC'
    }
    $dns = @(Get-DnsClientServerAddress -InterfaceIndex $nics[0].ifIndex |
        ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
    if ($dns.Count -ne 1 -or $dns[0] -ne '198.18.0.1') { throw 'Unexpected DNS endpoint' }
}

Assert-IsolatedNic
$root = (Resolve-Path "$PSScriptRoot/../..").Path
if ((Get-Location).Path -ne $root -or (git rev-parse HEAD) -cne $ReviewedCommit -or
    @(git status --porcelain=v1 --untracked-files=all).Count -ne 0) { throw 'Wrong source tree' }
if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:TEMP)).DriveFormat -ne 'NTFS') { throw 'NTFS required' }
. "$PSScriptRoot/libtest.ps1"
. "$PSScriptRoot/snapshot.ps1"
Assert-Pristine
# A registered runtime is mandatory: never allow an online bootstrap attempt.
$edge = 'Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
$registered = @("HKLM:\SOFTWARE\WOW6432Node\$edge","HKCU:\Software\$edge") | Where-Object {
    $pv = Get-ItemPropertyValue -Path $_ -Name pv -ErrorAction SilentlyContinue
    $pv -and $pv -ne '0.0.0.0'
}
if (-not $registered) { throw 'The offline image must already contain WebView2' }
$installers = @(Get-ChildItem -LiteralPath 'target/dist' -Filter 'VPN-Tunnel-Enforcer-Setup-*.exe' -File)
if ($installers.Count -ne 1 -or (Get-FileHash -LiteralPath $installers[0].FullName).Hash -ne $InstallerSha256) {
    throw 'Supply the single verified offline installer for this reviewed source'
}

Write-Host "Windows 11 build=$($os.BuildNumber); source=$ReviewedCommit; setup=$InstallerSha256"
$env:CARGO_NET_OFFLINE = 'true'
$env:CARGO_INCREMENTAL = '0'
$nonce = [guid]::NewGuid().ToString('N')
$work = Join-Path $env:TEMP ("vpnte-" + $nonce)
$null = New-Item -ItemType Directory -Path $work
$env:CARGO_TARGET_DIR = Join-Path $work 'build'
$xtask = @('run','--quiet','--offline','--locked','--manifest-path','xtask/Cargo.toml',
           '--target-dir',(Join-Path $work 'xtask'),'--')
& cargo @xtask verify
$binary = (Build-LabTests -Packages @('vpnte-service') -Test 'windows_lab')['windows_lab']
$exportTest = 'config_export::tests::ntfs_publishes_privately_without_overwriting_or_leaving_cancelled_bytes'
$export = (Build-LabTests -Packages @('vpnte-winnet'))['vpnte_winnet']
$sink = Join-Path $work 'vpnte-lab-sink.exe'
rustc --edition 2024 -D warnings --target x86_64-pc-windows-msvc -C target-feature=+crt-static "$PSScriptRoot/sink.rs" -o $sink
Write-Host "SINK SHA256=$((Get-FileHash -LiteralPath $sink).Hash)"
[IO.File]::WriteAllText((Join-Path $work 'isolated-guest'), $nonce)
Assert-LabBinary $binary
Assert-IsolatedNic
Assert-Pristine
$before = Get-NetworkFingerprint
Write-Host "BEFORE routes/dns/firewall-profiles=$before"
try {
    # Verify the real NTFS private-file contract before any service action.
    Assert-LabBinary $export
    try {
        $env:VPNTE_EXPORT_TEST_DISPOSABLE = '1'
        Invoke-LabCase $export.Path $exportTest $work $true
    } finally {
        $env:VPNTE_EXPORT_TEST_DISPOSABLE = $null
    }
    $env:VPNTE_WINDOWS_LAB = $nonce
    Invoke-LabCase $binary.Path 'isolated_windows_guest' $work $true 570000
    $env:VPNTE_WINDOWS_LAB = $null
    Assert-Pristine
    Assert-IsolatedNic
    if ((Get-NetworkFingerprint) -cne $before) { throw 'Service cycle changed baseline' }
    # The existing xtask exercises the NSIS installer, same-version upgrade,
    # installed app --smoke, service health, shortcuts and uninstall.
    & cargo @xtask smoke-install
} finally {
    $env:VPNTE_WINDOWS_LAB = $null
    $after = Get-NetworkFingerprint
    Write-Host "AFTER routes/dns/firewall-profiles=$after"
    Assert-Pristine -AfterSmoke
    Assert-IsolatedNic
    if ($before -cne $after) { throw 'Network snapshot changed' }
}
Write-Host 'PASS private NTFS export, service, two payload cycles, same-version upgrade, removal. Discard guest now.'
