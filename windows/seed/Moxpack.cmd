@echo off
setlocal
echo [%date% %time%] Launching Moxpack bootstrap from %~dp0
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0scripts\Start-Bootstrap.ps1"
set "moxpackExit=%errorlevel%"
echo [%date% %time%] Bootstrap exited with code %moxpackExit%
exit /b %moxpackExit%
