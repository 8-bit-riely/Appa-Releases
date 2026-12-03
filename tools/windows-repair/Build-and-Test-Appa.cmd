@echo off
setlocal EnableExtensions DisableDelayedExpansion
title Build and test Appa for Windows
set "APPA_SOURCE_COMMIT=5ccd8747aa53d068ff909113dc488b345e5e3c93"
set "APPA_BUILD_INPUT=%TEMP%\Appa-build-source-%RANDOM%-%RANDOM%"
set "APPA_CHECKOUT=%APPA_BUILD_INPUT%\Appa-Releases-%APPA_SOURCE_COMMIT%"
if exist "%APPA_BUILD_INPUT%" goto failed
mkdir "%APPA_BUILD_INPUT%" || goto failed

echo Getting the reviewed Windows build scripts from the Appa repository...
curl.exe --fail --silent --show-error --location --proto "=https" --proto-redir "=https" --retry 2 --max-time 180 --output "%APPA_BUILD_INPUT%\source.zip" "https://github.com/8-bit-riely/Appa-Releases/archive/%APPA_SOURCE_COMMIT%.zip"
if errorlevel 1 goto failed
tar.exe -xf "%APPA_BUILD_INPUT%\source.zip" -C "%APPA_BUILD_INPUT%"
if errorlevel 1 goto failed

echo Checking the source and starting the native Windows test...
powershell.exe -NoProfile -Command ^
  "$ErrorActionPreference='Stop'; $root=$env:APPA_CHECKOUT;" ^
  "$pins=@{'tools/windows-repair/Invoke-AppaWindowsRepair.ps1'='69ed2d7e3ce142e8223046229e46e052dd0c792335d23a8940157404800b625e'; 'tools/windows-repair/check_windows_package.py'='e6cda19a60d695c530970a66446012ec5136b7f4b07e7cc8b2ca72c62352707b'; 'tools/windows-repair/Test-Appa.ps1'='4e95928df631017f6fe9024520cef20fc41911d9b0068c66f54284e05be75c83'; 'source/Windows/build/rebuild_live_web.py'='f17f67c410db314dab3dde72cd8b8b170149d3dc3786e71bbab60dc2f1d0a491'};" ^
  "foreach($p in $pins.Keys){if((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root $p)).Hash -ne $pins[$p]){throw ('Unexpected source bytes: '+$p)}};" ^
  "$desktop=[Environment]::GetFolderPath('DesktopDirectory'); $work=Join-Path $desktop ('Appa-Windows-Test-'+[Guid]::NewGuid().ToString('N').Substring(0,8));" ^
  "$options=@{WorkDir=$work}; $original=Join-Path $desktop 'Appa Alpha 1.zip'; if(Test-Path -LiteralPath $original -PathType Leaf){$options.OriginalZip=$original};" ^
  "if(Get-Command py.exe -ErrorAction SilentlyContinue){$pythonPath= & py.exe -3 -c 'import sys; print(sys.executable)'; if($LASTEXITCODE -eq 0 -and $pythonPath){$options.Python=$pythonPath}};" ^
  "Write-Host ('Outputs: '+$work); & (Join-Path $root 'tools/windows-repair/Invoke-AppaWindowsRepair.ps1') @options"
if errorlevel 1 goto failed
echo.
echo Finished. The verified Windows ZIP and the two native website results are in the Desktop output folder shown above.
pause
exit /b 0

:failed
echo.
echo The build or native browser check did not finish successfully. The error is shown above.
pause
exit /b 1
