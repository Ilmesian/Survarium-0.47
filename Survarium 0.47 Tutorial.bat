@echo off
setlocal
cd /d "%~dp0" || goto :failed
if not exist "lobby_modules.py" goto :failed
type nul >"next_solo_tutorial.flag" || goto :failed
tasklist /FI "IMAGENAME eq survarium.exe" /NH | find /I "survarium.exe" >nul && exit /b 0
call "%~dp0Survarium 0.47 Solo.bat"
exit /b %errorlevel%
:failed
echo Could not select the local tutorial.
pause
exit /b 1
