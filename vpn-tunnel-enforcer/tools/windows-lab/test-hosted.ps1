# PowerShell 7: local parser fixtures only. Does not invoke Cargo or any PE.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/libtest.ps1"
& "$PSScriptRoot/hosted.ps1" -SelfTest

$root = Join-Path ([IO.Path]::GetTempPath()) ('vpn-lab-parser-' + [guid]::NewGuid().ToString('N'))
$previous = $env:CARGO_TARGET_DIR
$env:CARGO_TARGET_DIR = Join-Path $root 'target'
$null = New-Item -ItemType Directory -Path $env:CARGO_TARGET_DIR
try {
    function cargo {
        if ($args -notcontains '--locked' -or $args -notcontains '--offline' -or
            $args -notcontains '--no-run') { throw 'Unexpected Cargo arguments' }
        $global:LASTEXITCODE = $script:CargoCode
        '{"reason":"build-finished","success":true}'
        foreach ($item in $script:Outputs) {
            $item | ConvertTo-Json -Depth 4 -Compress
        }
    }
    function Fixture([string] $Name, [string] $Kind) {
        $path = Join-Path $env:CARGO_TARGET_DIR "$Name.exe"
        [IO.File]::WriteAllText($path, 'inert fixture')
        @{ reason='compiler-artifact'; profile=@{test=$true}; executable=$path
           target=@{name=$Name; kind=@($Kind)} }
    }
    function Reject([scriptblock] $Case) {
        try { & $Case } catch { return }
        throw 'Accepted a missing, duplicated, stale or failed build'
    }
    $script:CargoCode = 0
    $one = Fixture 'test_one' 'lib'
    $two = Fixture 'test_two' 'lib'
    $script:Outputs = @($one,$two)
    $built = Build-LabTests @('test-one','test-two')
    Assert-LabBinary $built['test_one']
    Assert-LabBinary $built['test_two']
    [IO.File]::AppendAllText($one.executable, 'changed')
    Reject { Assert-LabBinary $built['test_one'] }
    $script:Outputs = @($two,$two)
    Reject { Build-LabTests @('test-two') }
    $script:Outputs = @($two)
    Reject { Build-LabTests @('test-one') }
    $script:CargoCode = 101
    Reject { Build-LabTests @('test-two') }
    $script:CargoCode = 0
    $script:Outputs = @((Fixture 'windows_lab' 'test'))
    $guest = Build-LabTests -Packages @('vpnte-service') -Test 'windows_lab'
    Assert-LabBinary $guest['windows_lab']
    Write-Host 'Cargo selection, hashes and nonzero/empty/duplicate checks passed.'
} finally {
    $env:CARGO_TARGET_DIR = $previous
    [IO.Directory]::Delete($root, $true)
}
