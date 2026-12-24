@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (echo Python launcher not found. Install Python 3.11+ and enable PATH.& exit /b 1)
py -3.11 -m venv .venv
if errorlevel 1 exit /b 1
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if not exist config.yaml copy config.example.yaml config.yaml
if errorlevel 1 exit /b 1
echo Installation complete. Review config.yaml, then run start.bat.
