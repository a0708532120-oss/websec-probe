@echo off
rem Double-click to open the websec-probe web UI (needs Node.js 18 or newer).
cd /d "%~dp0"
node web\server.mjs --open
if errorlevel 1 pause
