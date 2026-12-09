@echo off
cd /d "%~dp0.."
python -m backend.app.simulate
pause
