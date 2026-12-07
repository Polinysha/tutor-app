@echo off
chcp 65001 >nul
cd /d "%~dp0"
start "" http://localhost:8000
python server.py || py server.py
pause
