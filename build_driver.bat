@echo off
rem =============================================================================
rem  ZKShield.sys  build script  (Windows Driver Kit required)
rem
rem  HOW TO USE
rem    1. Install "Visual Studio Build Tools 2022" (C++ workload) + "Windows 11 WDK"
rem       (or mount the EWDK ISO and open "LaunchBuildEnv.cmd")
rem    2. Open "x64 Native Tools Command Prompt for VS 2022" (run as Administrator)
rem    3. cd into this folder, run:  build_driver.bat
rem  RESULT:  ZKShield.sys  next to ZKShield.c
rem =============================================================================
setlocal EnableExtensions

if not defined VCToolsInstallDir (
  echo [!] Visual Studio C++ environment is not loaded.
  echo     Open "x64 Native Tools Command Prompt for VS 2022" and run this again.
  pause
  exit /b 1
)

rem ---- pick the newest WDK kernel headers found on the machine ----------------
set "WDKROOT=C:\Program Files (x86)\Windows Kits\10"
set "KVER="
for /f "delims=" %%V in ('dir /b /ad /o-n "%WDKROOT%\Include" 2^>nul') do (
  if exist "%WDKROOT%\Include\%%V\km\ntddk.h" (
    if not defined KVER set "KVER=%%V"
  )
)
if not defined KVER (
  echo [!] WDK kernel headers not found under "%WDKROOT%\Include".
  echo     Install the Windows Driver Kit ^(WDK^) or use the EWDK ISO.
  pause
  exit /b 1
)

echo [*] Using WDK version: %KVER%
set "KINC=%WDKROOT%\Include\%KVER%"
set "KLIB=%WDKROOT%\Lib\%KVER%"

echo [*] Compiling ZKShield.c ...
cl /nologo /kernel /GS- /c /W4 /O2 ^
   /D_AMD64_ /DAMD64 /D_WIN64 /DWIN64 ^
   /DNTDDI_VERSION=0x0A000000 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 ^
   /I"%KINC%\km" /I"%KINC%\km\crt" /I"%KINC%\shared" ^
   ZKShield.c
if errorlevel 1 (
  echo [!] compile failed
  pause
  exit /b 1
)

echo [*] Linking ZKShield.sys ...
link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry ^
   /OPT:REF /OPT:ICF /INCREMENTAL:NO ^
   /OUT:ZKShield.sys ^
   ZKShield.obj ^
   "%KLIB%\km\x64\fltmgr.lib" ^
   "%KLIB%\km\x64\ntoskrnl.lib" ^
   "%KLIB%\km\x64\filters.lib"
if errorlevel 1 (
  echo [!] link failed
  pause
  exit /b 1
)

echo.
echo [OK] ZKShield.sys built:
dir /b ZKShield.sys
echo.
echo Next: copy ZKShield.sys next to neural_watchdog_v3.ps1 and run the script as Admin.
echo       The script installs it as a minifilter and loads it (KDU / testsigning
echo       fallback is handled automatically when the driver is unsigned).
endlocal
