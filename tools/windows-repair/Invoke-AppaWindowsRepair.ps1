#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OriginalZip,
    [string]$WorkDir = (Join-Path ([IO.Path]::GetTempPath()) ("AppaWindowsRepair-" + [Guid]::NewGuid().ToString('N'))),
    [string]$Python = "python"
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT' -or -not [Environment]::Is64BitOperatingSystem) {
    throw 'Run this command on 64-bit Windows with a visible desktop session.'
}

$project = (Resolve-Path (Join-Path $PSScriptRoot '..\..\source\Windows')).Path
$builder = Join-Path $project 'build\rebuild_live_web.py'
$pin = Join-Path $project 'build\live-web-inputs.json'
$uiTest = Join-Path $PSScriptRoot 'Test-Appa.ps1'
foreach ($file in @($builder, $pin, $uiTest, (Join-Path $PSScriptRoot 'check_windows_package.py'))) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing build input: $file" }
}
& $Python -I -c "import sys; sys.exit(0 if sys.version_info >= (3,12) else 1)"
if ($LASTEXITCODE -ne 0) { throw 'Python 3.12 or newer is required.' }

$work = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkDir)
if (Test-Path -LiteralPath $work) { throw "Choose a fresh output folder; it already exists: $work" }
$null = New-Item -ItemType Directory -Path $work -ErrorAction Stop
Write-Host "Windows repair evidence and outputs: $work"

if ($OriginalZip) {
    $original = (Resolve-Path -LiteralPath $OriginalZip).Path
} else {
    $original = Join-Path $work 'Appa.Alpha.1.zip'
    $release = 'https://github.com/8-bit-riely/Appa-Releases/releases/download/v0.5.0-alpha.1/Appa.Alpha.1.zip'
    & curl.exe --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 600 --output $original $release
    if ($LASTEXITCODE -ne 0) { throw 'Could not download the original Windows release ZIP.' }
}
$baseline = '4675ebfef8665d4566f5920a6486fb3296bb5c071dc105871ffc337908a3dd93'
if ((Get-FileHash -LiteralPath $original -Algorithm SHA256).Hash -ne $baseline) { throw 'Original Windows ZIP failed its published SHA-256 check.' }

$build = Join-Path $work 'build'
$extracted = Join-Path $work 'extracted'
$evidence = Join-Path $work 'evidence'
& $Python -B $builder $original --out $build
if ($LASTEXITCODE -ne 0) { throw 'The native Windows repair build failed.' }
$builtLauncherHash = (Get-FileHash -LiteralPath (Join-Path $build 'Appa\Appa.exe') -Algorithm SHA256).Hash
$receipt = Get-Content -Raw -LiteralPath (Join-Path $build 'build.json') | ConvertFrom-Json
if ($builtLauncherHash -ne $receipt.launcher_sha256) { throw 'Build receipt and produced launcher SHA-256 differ.' }
& $Python -I -B (Join-Path $PSScriptRoot 'check_windows_package.py') $build $extracted $pin
if ($LASTEXITCODE -ne 0) { throw 'ZIP verification or extracted launcher tests failed.' }

# Start the UI test in its own STA process; its exit code belongs to this invocation.
$winPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
& $winPowerShell -NoProfile -STA -File $uiTest -AppRoot (Join-Path $extracted 'Appa') -BuildDir $build -EvidenceDir $evidence -ExpectedLauncherSha256 $builtLauncherHash
if ($LASTEXITCODE -ne 0) { throw "Native website acceptance did not pass. See $evidence" }
$result = Get-Content -Raw -LiteralPath (Join-Path $evidence 'result.json') | ConvertFrom-Json
if ($result.passed -isnot [bool] -or -not $result.passed -or $result.launcherSha256 -ne $builtLauncherHash -or
    $result.runtimeSha256 -ne $receipt.runtime_sha256 -or
    $result.guestSha256 -ne (Get-FileHash -LiteralPath (Join-Path $extracted 'Appa\runtime\cef\appa-guest.exe') -Algorithm SHA256).Hash) {
    throw 'Native evidence does not verify this Windows build.'
}
if (@($result.sites).Count -ne 2) { throw 'Expected two distinct homepage results.' }
foreach ($hostName in @('www.google.com', 'www.youtube.com')) {
    $site = @($result.sites | Where-Object { $_.requestedHost -eq $hostName })
    if ($site.Count -ne 1 -or $site[0].passed -isnot [bool] -or -not $site[0].passed) {
        throw "No passing native homepage evidence for $hostName"
    }
}
Write-Host "Native homepage acceptance passed. Verified Windows repair ZIP: $(Join-Path $build 'Appa-Alpha-1-Live-Web-Repair-Windows-x64.zip')"
