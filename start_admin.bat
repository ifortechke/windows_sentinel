@echo off
setlocal
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (echo Run install.bat first.& exit /b 1)
powershell.exe -NoProfile -Command "Start-Process -FilePath '%~dp0.venv\Scripts\python.exe' -ArgumentList '-m','app.main' -WorkingDirectory '%~dp0' -Verb RunAs"
if errorlevel 1 echo Elevation was cancelled or failed.
