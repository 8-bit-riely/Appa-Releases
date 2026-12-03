@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem Usage: compile.cmd EXISTING-GENERATED-DIR EXISTING-CANDIDATE-DIR
if "%~2"=="" exit /b 2
set "gen=%~f1"
set "candidate=%~f2"
for %%D in ("%~dp0..\launcher") do set "launcher=%%~fD"
if not exist "%gen%\runtime_manifest.h" exit /b 2
if not exist "%candidate%\runtime\" exit /b 2
if not defined VSCMD_ARG_TGT_ARCH (
  for /f "usebackq tokens=*" %%I in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do call "%%I\Common7\Tools\VsDevCmd.bat" -no_logo -arch=x64 -host_arch=x64
)
if /i not "%VSCMD_ARG_TGT_ARCH%"=="x64" exit /b 2
pushd "%gen%" || exit /b 2
rc /nologo /I "%launcher%" /I "%candidate%\runtime\app\art" /fo launcher.res "%launcher%\launcher.rc"
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /EHsc /O2 /MT /W4 /sdl /GS /guard:cf /utf-8 /Brepro /experimental:deterministic ^
  "/pathmap:%launcher%=C:\AppaBuild\launcher" "/pathmap:%gen%=C:\AppaBuild\generated" ^
  /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /I "%gen%" "%launcher%\launcher.cpp" "%launcher%\verified_runtime.cpp" launcher.res /Fe:"%candidate%\Appa.exe" /link /SUBSYSTEM:WINDOWS /MANIFEST:NO /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT /DEPENDENTLOADFLAG:0x800 /guard:cf /Brepro user32.lib advapi32.lib bcrypt.lib shell32.lib ole32.lib uuid.lib
set "result=%errorlevel%"
popd
exit /b %result%
