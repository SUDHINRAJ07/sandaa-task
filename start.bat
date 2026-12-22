@echo off
setlocal
cd /d "%~dp0"
title Live Task Board

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is not installed or not in PATH.
  echo Please install Node.js from https://nodejs.org/ and try again.
  pause
  exit /b 1
)

if "%PORT%"=="" set "PORT=3000"
if not "%~1"=="" set "PORT=%~1"

node -e "fetch('http://127.0.0.1:' + process.argv[1] + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))" "%PORT%" >nul 2>nul
if not errorlevel 1 (
  echo Live Task Board is already running!
  echo Local link : http://localhost:%PORT%
  node -e "const os=require('os'); for(const list of Object.values(os.networkInterfaces())){if(!list)continue; for(const e of list){if(e.family==='IPv4'&&!e.internal)console.log('LAN link   : http://' + e.address + ':' + process.argv[1]);}}" "%PORT%"
  start http://localhost:%PORT%
  echo.
  pause
  exit /b 0
)

echo Starting Live Task Board on port %PORT%...
start /b cmd /c "ping -n 2 127.0.0.1 >nul & start http://localhost:%PORT%"
node server.js

echo.
echo Server stopped.
pause
