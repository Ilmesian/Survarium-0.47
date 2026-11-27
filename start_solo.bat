@echo off
rem [SOLO EDIT] new file: client-run local match through lobby 0x83 sub 0x5B (lobby_modules.py --match-world solo)
cd /d "%~dp0"
echo Solo: Play loads a map that the game client runs by itself. No match server, no observer, no snapshots.
echo Bots alternate teams (15 bots: 7 allies, 8 enemies). Random AI levels 1-5.
set "BOTS=0"
set /p BOTS=Number of bots, 0-15 [%BOTS%]:
if "%BOTS%"=="" set "BOTS=0"
echo.
echo Maps: every Play picks a random map from your choice.
echo   empty            = all 304 maps, every mode
echo   tdm / ah / ctp / br / slr_vn = one mode (team deathmatch, artefact hunt, capture the point, ...)
echo   level_03         = one level, every mode
echo   level_03_day_tdm = one level, time of day and mode (or an exact name from magic_list.json)
set "FILTER="
set /p FILTER=Map or mode [all]:
where py >nul 2>nul
if errorlevel 1 (
 python lobby_modules.py --stage 2 --items-file all_items.txt --equip --log modules_log.txt --match-profile all --match-world solo --bots %BOTS% --solo-filter "%FILTER%"
) else (
 py -3 lobby_modules.py --stage 2 --items-file all_items.txt --equip --log modules_log.txt --match-profile all --match-world solo --bots %BOTS% --solo-filter "%FILTER%"
)
pause
