@echo off
title Uninstall NEXUS PC Environment
cd /d "%~dp0"

echo This removes the NEXUS PC virtual environment (.venv) and Desktop shortcut.
echo Your settings/logs in %%LOCALAPPDATA%%\NexusPC will NOT be deleted.
set /p "CONFIRM=Proceed? (Y/N) > "
if /i not "%CONFIRM%"=="Y" exit /b 0

if exist ".venv" rmdir /s /q ".venv"
powershell -NoProfile -Command "$p = [Environment]::GetFolderPath('Desktop') + '\NEXUS PC.lnk'; if (Test-Path $p) { Remove-Item $p -Force }"
echo Done.
pause
