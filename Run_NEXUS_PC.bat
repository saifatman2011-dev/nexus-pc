@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" "main.py"
) else if exist ".venv\Scripts\python.exe" (
    start "" ".venv\Scripts\python.exe" "main.py"
) else (
    where pythonw >nul 2>&1
    if %errorlevel%==0 (
        start "" pythonw "main.py"
    ) else (
        echo NEXUS PC is not installed yet. Run Install_NEXUS_PC.bat first.
        pause
    )
)
