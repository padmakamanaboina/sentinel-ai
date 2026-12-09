@echo off
cd /d "%~dp0.."
uvicorn backend.app.api:app --reload --port 8001
pause
