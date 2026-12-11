@echo off
setlocal
set "REPO_ROOT=%~dp0.."
cd /d "%REPO_ROOT%"

if exist "%REPO_ROOT%\.venv\Scripts\pythonw.exe" (
    start "" "%REPO_ROOT%\.venv\Scripts\pythonw.exe" -m validator_ui
) else if exist "%REPO_ROOT%\.venv\Scripts\python.exe" (
    "%REPO_ROOT%\.venv\Scripts\python.exe" -m validator_ui
) else (
    set "PYTHONPATH=%REPO_ROOT%\src"
    python -m validator_ui
)
