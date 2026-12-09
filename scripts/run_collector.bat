@echo off
cd /d "%~dp0.."
echo Run this window as Administrator. && python -m collector.windows_collector
pause
