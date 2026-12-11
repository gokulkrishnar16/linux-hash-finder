@echo off
setlocal
set "PROJECT_DIR=%~dp0"
set "PYTHONW=%PROJECT_DIR%.venv\Scripts\pythonw.exe"
set "PYTHON=%PROJECT_DIR%.venv\Scripts\python.exe"

if exist "%PYTHONW%" (
    start "" "%PYTHONW%" -m hash_finder.main %*
) else if exist "%PYTHON%" (
    start "" "%PYTHON%" -m hash_finder.main %*
) else (
    echo Virtual environment not found. Run install.ps1 first:
    echo   powershell -ExecutionPolicy Bypass -File "%PROJECT_DIR%install.ps1"
    pause
)
