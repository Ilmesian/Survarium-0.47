@echo off
setlocal
cd /d "%~dp0" || goto :failed
if not exist "survarium.exe" goto :failed
if not exist "lobby_modules.py" goto :failed
set "BOTS=15"
call :ready
if not errorlevel 1 goto :game
where py >nul 2>nul
if errorlevel 1 goto :python
start "Survarium 0.47 Server" py -3 lobby_modules.py --stage 2 --items-file all_items.txt --equip --log modules_log.txt --match-profile all --match-world solo --bots %BOTS%
goto :wait
:python
where python >nul 2>nul || goto :failed
start "Survarium 0.47 Server" python lobby_modules.py --stage 2 --items-file all_items.txt --equip --log modules_log.txt --match-profile all --match-world solo --bots %BOTS%
:wait
for /L %%i in (1,1,30) do (
  call :ready
  if not errorlevel 1 goto :game
  timeout /t 1 /nobreak >nul
)
:failed
echo Could not start Survarium. Check the game folder and modules_log.txt.
pause
exit /b 1
:ready
powershell.exe -NoProfile -Command "foreach ($endpoint in [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()) { if ($endpoint.Port -eq 65000 -and $endpoint.Address.ToString() -eq '127.0.0.1') { exit 0 } }; exit 1"
exit /b %errorlevel%
:game
call dragexehere.bat "%CD%\survarium.exe"
exit /b %errorlevel%
