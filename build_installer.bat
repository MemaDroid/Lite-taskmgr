@echo off
rem Builds the program and then the Inno Setup installer.
rem Requires: Rust (https://rustup.rs) and Inno Setup 6.3+ (https://jrsoftware.org/isinfo.php)
cd /d "%~dp0"

cargo build --release
if errorlevel 1 (
  echo.
  echo [ERROR] cargo build failed
  pause
  exit /b 1
)

set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" (
  echo.
  echo [ERROR] Inno Setup 6 not found. Install it or open installer.iss manually.
  pause
  exit /b 1
)

"%ISCC%" installer.iss
if errorlevel 1 (
  echo.
  echo [ERROR] installer build failed
  pause
  exit /b 1
)

echo.
echo Done: installer_output\LiteTaskMgr_Setup_0.3.0.exe
pause
