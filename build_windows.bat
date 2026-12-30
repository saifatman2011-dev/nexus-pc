@echo off
REM Build script for packaging NEXUS PC into dist\NexusPC\NexusPC.exe on Windows

echo === NEXUS PC Windows Build ===
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pytest tests -v
if errorlevel 1 (
    echo Tests failed! Aborting build.
    exit /b 1
)

python -m PyInstaller --noconfirm --clean nexus_pc.spec
if errorlevel 1 (
    echo PyInstaller build failed!
    exit /b 1
)

echo.
echo Build succeeded! Executable located at: dist\NexusPC\NexusPC.exe
pause
