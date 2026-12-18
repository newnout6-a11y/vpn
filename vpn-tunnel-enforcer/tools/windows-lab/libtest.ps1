# PowerShell 7. A successful process exit by itself can mean zero tests or an
# ignored case. Require a named pass and inspect captured output for skips.
function Assert-OnePass([string] $Name, [string] $Out, [string] $Err, [int] $Code) {
    $expected = '(?m)^test ' + [regex]::Escape($Name) + ' \.\.\. ok\r?$'
    $summary = '(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;'
    if ($Code -ne 0 -or ($Out.Length + $Err.Length) -gt 100000 -or
        [regex]::Matches($Out, $expected).Count -ne 1 -or
        [regex]::Matches($Out, $summary).Count -ne 1 -or
        [regex]::Matches($Out, '(?m)^test result:').Count -ne 1 -or
        "$Out $Err" -match '(?i)\bskip(?:ped|ping)?\b') {
        # Don't leak synthetic secrets, socket addresses or the runner's paths into public CI logs.
        throw "Expected one executed pass for $Name (exit $Code)"
    }
}

function Invoke-LabCase([string] $Binary, [string] $Name, [string] $Directory,
                        [bool] $Ignored = $false, [int] $TimeoutMs = 30000) {
    if ($Name -cnotmatch '^[a-z0-9_]+(?:::[a-z0-9_]+)*$') { throw 'Malformed test name' }
    $start = [Diagnostics.ProcessStartInfo]::new($Binary)
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.WorkingDirectory = $Directory
    foreach ($arg in @('--exact', $Name, '--show-output', '--test-threads=1', '--color=never')) {
        $start.ArgumentList.Add($arg)
    }
    if ($Ignored) { $start.ArgumentList.Add('--ignored') }
    foreach ($key in @('GH_TOKEN','GITHUB_TOKEN','VPNTE_LAN_TESTS','RUST_LOG','RUST_TEST_NOCAPTURE')) {
        $null = $start.Environment.Remove($key)
    }
    $start.Environment['TEMP'] = $Directory
    $start.Environment['TMP'] = $Directory
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $proc = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutMs)) {
            $proc.Kill($true)
            $null = $proc.WaitForExit(3000)
            throw "Timeout for $Name"
        }
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]] @($stdout,$stderr), 3000)) {
            throw "Open output handle after $Name"
        }
        Assert-OnePass $Name $stdout.Result $stderr.Result $proc.ExitCode
        foreach ($line in ($stdout.Result -split "\r?\n")) {
            if ($line -cmatch '^LAB_STEP [a-z0-9_]{1,60}$') { Write-Host $line }
        }
        Write-Host "PASS $Name ms=$($watch.ElapsedMilliseconds)"
    } finally { $proc.Dispose() }
}

# Compile several packages in one locked Cargo invocation. No globbing obsolete
# executables from target/ and no test execution during the build.
function Build-LabTests([string[]] $Packages, [string] $Test = '') {
    $kind = if ($Test) { 'test' } else { 'lib' }
    $build = @('test','--no-run','--locked','--offline','--target','x86_64-pc-windows-msvc',
               '--message-format=json-render-diagnostics')
    if ($Test) { $build += @('--test',$Test) } else { $build += '--lib' }
    foreach ($package in $Packages) { $build += @('-p',$package) }
    $artifacts = @{}
    $sep = [IO.Path]::DirectorySeparatorChar
    $base = [IO.Path]::GetFullPath($env:CARGO_TARGET_DIR).TrimEnd($sep) + $sep
    $wanted = if ($Test) { @($Test) } else { $Packages.Replace('-', '_') }
    & cargo @build | ForEach-Object {
        if (-not $_.StartsWith('{')) { return }
        $m = $_ | ConvertFrom-Json -AsHashtable
        if ($m.reason -ne 'compiler-artifact' -or -not $m.profile.test -or
            $m.target.kind -notcontains $kind -or $wanted -cnotcontains $m.target.name -or
            -not $m.executable) { return }
        $name = $m.target.name
        $exe = [IO.Path]::GetFullPath($m.executable)
        if ($artifacts.ContainsKey($name) -or
            -not $exe.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or
            -not $exe.EndsWith('.exe',[StringComparison]::OrdinalIgnoreCase) -or
            -not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Unexpected binary for $name" }
        $artifacts[$name] = @{ Path=$exe; Hash=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash }
    }
    if ($LASTEXITCODE -ne 0) { throw 'Offline Cargo build failed' }
    foreach ($name in $wanted) {
        if (-not $artifacts.ContainsKey($name)) { throw "Missing $name" }
        Write-Host "BINARY $name SHA256=$($artifacts[$name].Hash)"
    }
    return $artifacts
}

function Assert-LabBinary($Artifact) {
    if ((Get-FileHash -LiteralPath $Artifact.Path -Algorithm SHA256).Hash -cne $Artifact.Hash) {
        throw 'Test binary changed'
    }
}
