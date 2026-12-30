@echo off
setlocal enabledelayedexpansion
title NEXUS PC - Windows Setup Installer

echo ========================================================
echo   NEXUS PC - All-in-One Windows Optimization ^& Security
echo   One-Click Installer
echo ========================================================
echo.

cd /d "%~dp0"

REM 1. Check for Python 3.11+
set "PYTHON_CMD="
where python >nul 2>&1
if %errorlevel%==0 (
    python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if !errorlevel!==0 set "PYTHON_CMD=python"
)
if "%PYTHON_CMD%"=="" (
    where py >nul 2>&1
    if %errorlevel%==0 (
        py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
        if !errorlevel!==0 set "PYTHON_CMD=py -3"
    )
)

if "%PYTHON_CMD%"=="" (
    echo [!] Python 3.10+ was not found on this PC.
    where winget >nul 2>&1
    if !errorlevel!==0 (
        echo Would you like to install Python 3.12 automatically via winget? (Y/N)
        set /p "INST_PY=> "
        if /i "!INST_PY!"=="Y" (
            winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
            echo.
            echo Python installed. Please close and re-run Install_NEXUS_PC.bat.
            pause
            exit /b 0
        )
    )
    echo Please install Python 3.12 from https://www.python.org/downloads/
    echo (Be sure to check "Add Python to PATH") and re-run this installer.
    pause
    exit /b 1
)

echo [OK] Found Python: %PYTHON_CMD%

REM 2. Create isolated virtual environment
if not exist ".venv\Scripts\python.exe" (
    echo [*] Creating isolated environment (.venv)...
    %PYTHON_CMD% -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
)

REM 3. Install dependencies
echo [*] Installing PySide6 and psutil dependencies...
".venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Failed to install dependencies.
    pause
    exit /b 1
)

REM 4. Create Desktop Shortcut
echo [*] Creating Desktop shortcut...
powershell -NoProfile -Command "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut([Environment]::GetFolderPath('Desktop') + '\NEXUS PC.lnk'); $s.TargetPath = '%~dp0Run_NEXUS_PC.bat'; $s.WorkingDirectory = '%~dp0'; $s.Description = 'NEXUS PC - Optimization & Security Suite'; $s.Save()"

echo.
echo ========================================================
echo   Installation Complete!
echo   - Desktop shortcut created: NEXUS PC
echo   - To build a standalone .exe, run build_windows.bat
echo ========================================================
echo.
set /p "LAUNCH=Launch NEXUS PC now? (Y/N) > "
if /i "%LAUNCH%"=="Y" (
    start "" "%~dp0Run_NEXUS_PC.bat"
)
exit /b 0
