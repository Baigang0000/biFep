@echo off
setlocal

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
  echo error: vswhere.exe was not found. Install Visual Studio 2022 Build Tools with the C++ workload and a Windows SDK. 1>&2
  exit /b 2
)

for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "BD_FEP_VS=%%i"
if not defined BD_FEP_VS (
  echo error: Visual Studio C++ build tools were not found. 1>&2
  exit /b 2
)

call "%BD_FEP_VS%\Common7\Tools\VsDevCmd.bat" -no_logo -arch=x64 -host_arch=x64
if errorlevel 1 exit /b %errorlevel%

if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=%TEMP%\bd-fep-target"
cargo %*
exit /b %errorlevel%
