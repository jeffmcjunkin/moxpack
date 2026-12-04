@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem Native SYSSETUP invokes this through the fixed System32 cmd.exe path.
rem Only suppress CD1's interactive launcher; Bootstrap still installs R2.
rem Clear an inherited variable that could shadow cmd's actual child status.
set "ERRORLEVEL="
if not "%~1"=="" exit /b 87
if not exist "C:\Moxpack\private\." exit /b 3

>"C:\Moxpack\private\prelogon.exit-code.txt" echo not-complete|| exit /b 5
>"C:\Moxpack\private\prelogon-query.exit-code.txt" echo not-run|| exit /b 5
type nul >"C:\Moxpack\private\prelogon-query.stdout.log" || exit /b 5
type nul >"C:\Moxpack\private\prelogon-query.stderr.log" || exit /b 5

"C:\WINDOWS\System32\reg.exe" ADD "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\R2Setup" /v cd2chain /t REG_DWORD /d 0 /f >"C:\Moxpack\private\prelogon-add.stdout.log" 2>"C:\Moxpack\private\prelogon-add.stderr.log"
set "MOXPACK_PRELOGON_EXIT=%ERRORLEVEL%"
>"C:\Moxpack\private\prelogon-add.exit-code.txt" echo %MOXPACK_PRELOGON_EXIT%|| exit /b 5
if not "%MOXPACK_PRELOGON_EXIT%"=="0" goto finish

"C:\WINDOWS\System32\reg.exe" QUERY "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\R2Setup" /v cd2chain >"C:\Moxpack\private\prelogon-query.stdout.log" 2>"C:\Moxpack\private\prelogon-query.stderr.log"
set "MOXPACK_PRELOGON_EXIT=%ERRORLEVEL%"
>"C:\Moxpack\private\prelogon-query.exit-code.txt" echo %MOXPACK_PRELOGON_EXIT%|| exit /b 5

:finish
>"C:\Moxpack\private\prelogon.exit-code.txt" echo %MOXPACK_PRELOGON_EXIT%|| exit /b 5
exit /b %MOXPACK_PRELOGON_EXIT%
