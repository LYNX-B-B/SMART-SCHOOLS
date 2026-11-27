@echo off
setlocal
cd /d "%~dp0"
title School Portal - keep this window open
echo.
echo ================================================
echo   SCHOOL PORTAL
echo ================================================
echo.

where node >nul 2>nul
if errorlevel 1 goto nonode
node -e "const [a,b]=process.versions.node.split('.').map(Number);process.exit(a>22||(a===22&&b>=13)?0:1)"
if errorlevel 1 goto oldnode

rem First time only: create the administrator login
node --disable-warning=ExperimentalWarning init-admin.js admin "School Administrator" > FIRST-LOGIN.txt 2>nul
if errorlevel 1 (
  del FIRST-LOGIN.txt >nul 2>nul
) else (
  echo FIRST TIME SETUP
  echo -----------------
  type FIRST-LOGIN.txt
  echo.
  echo This was also saved in the file FIRST-LOGIN.txt in this folder.
  echo Sign in, choose a new password, then DELETE the file FIRST-LOGIN.txt.
  echo.
  pause
)

echo Starting the portal...
echo.
echo   On THIS laptop open:   http://localhost:3000
echo   Other phones or laptops on the same school WiFi can open:
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /c:"IPv4"') do echo      http://%%a:3000
echo.
echo   If Windows asks about the firewall, click "Allow access".
echo   KEEP THIS WINDOW OPEN. Closing it switches the portal off.
echo.
start "" http://localhost:3000
node --disable-warning=ExperimentalWarning server.js
echo.
echo The portal stopped. See the message above. Double-click this file to start again.
pause
exit /b

:nonode
echo Node.js is not installed on this laptop yet.
echo.
echo 1. A web page will open. Click the big green button to download Node.js.
echo 2. Open the downloaded file and keep clicking Next, then Finish.
echo 3. Double-click START-SCHOOL-PORTAL.bat again.
echo.
start "" https://nodejs.org/en/download
pause
exit /b

:oldnode
echo The installed Node.js is too old. Please install the newest version from nodejs.org.
echo Then double-click START-SCHOOL-PORTAL.bat again.
start "" https://nodejs.org/en/download
pause
exit /b
