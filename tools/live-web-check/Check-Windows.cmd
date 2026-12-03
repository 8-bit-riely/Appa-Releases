@echo off
setlocal DisableDelayedExpansion
set "APPA_CHECK_KIT=%~dp0"
set "APPA_CHECK_ROOT=%~1"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -STA -Command ^
 "$ErrorActionPreference = 'Stop'; $exitCode = 1; $tmp = $null;" ^
 "try {" ^
 "  $root = $env:APPA_CHECK_ROOT;" ^
 "  if (-not $root) { Add-Type -AssemblyName System.Windows.Forms; $dialog = New-Object System.Windows.Forms.FolderBrowserDialog; $dialog.Description = 'Select the extracted Appa folder containing Appa.exe and runtime'; $dialog.ShowNewFolderButton = $false; if ($dialog.ShowDialog() -ne 'OK') { exit 1 }; $root = $dialog.SelectedPath; $dialog.Dispose() };" ^
 "  $python = Join-Path $root 'runtime\python'; $pins = Get-Content -Raw -LiteralPath (Join-Path $env:APPA_CHECK_KIT 'windows-python.json') | ConvertFrom-Json;" ^
 "  $tmp = Join-Path ([IO.Path]::GetTempPath()) ('appa-check-' + [Guid]::NewGuid().ToString('N')); [void][IO.Directory]::CreateDirectory($tmp);" ^
 "  foreach ($entry in $pins.PSObject.Properties) { $src = Join-Path $python $entry.Name; $dst = Join-Path $tmp $entry.Name; [IO.File]::Copy($src,$dst); if ((Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash -ne $entry.Value) { throw 'Runtime mismatch' } };" ^
 "  Write-Host '[PASS] Verified the bundled Windows Python runtime.'; Push-Location -LiteralPath $tmp; try { & (Join-Path $tmp 'python.exe') -I -B (Join-Path $env:APPA_CHECK_KIT 'check.py') $root; $exitCode = $LASTEXITCODE } finally { Pop-Location }" ^
 "} catch { Write-Host '[STOP] Could not verify and start the Alpha 1 runtime. Choose the extracted folder containing Appa.exe and runtime.' }" ^
 "finally { if ($tmp -and [IO.Directory]::Exists($tmp)) { [IO.Directory]::Delete($tmp,$true) } }; exit $exitCode"
set "APPA_RESULT=%ERRORLEVEL%"
pause
exit /b %APPA_RESULT%
