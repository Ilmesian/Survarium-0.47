@echo off
rem [SOLO EDIT] new file: drag survarium.exe (game\binaries\x86) onto this file to start it against the local server
setlocal
if "%~1"=="" (
  echo Drag survarium.exe from the game folder ^(game\binaries\x86^) onto this file.
  pause
  exit /b 1
)
if /i not "%~x1"==".exe" (
  echo "%~nx1" is not an .exe file. Drag survarium.exe onto this file.
  pause
  exit /b 1
)
if not exist "%~1" (
  echo File not found: "%~1"
  pause
  exit /b 1
)
netstat -an | find ":65000" | find "LISTENING" >nul
if errorlevel 1 (
  echo The local server is not running. Start start_solo.bat ^(or start_modules.bat^) first, then try again.
  pause
  exit /b 1
)
echo Starting "%~1"
echo Settings and log folder: %LOCALAPPDATA%\Survarium
rem Only keys the 0.47 client knows: an unknown command-line key stops it with an error dialog.
rem One client locale controls both menu text and localized voice collections.
setlocal EnableDelayedExpansion
set "client_language=russian"
for %%L in (russian english ukrainian german polish french spanish) do (
  if /i "!SURVARIUM_LANGUAGE!"=="%%L" set "client_language=%%L"
)
for %%L in (!client_language!) do endlocal & set "client_language=%%L"
start "" /D "%~dp1" "%~1" -localization=%client_language% -server=127.0.0.1:65000 -account_name=test -account_password=test -silent_login_client=1 -product_name=Survarium
endlocal
