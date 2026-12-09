@echo off
cd /d "%~dp0.."
python -m backend.app.evaluate --agent
pause
