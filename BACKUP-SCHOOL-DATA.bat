@echo off
setlocal
cd /d "%~dp0"
title School Portal backup
node --disable-warning=ExperimentalWarning backup.js
echo.
echo The backup copy is in the folder  data\backups
echo Copy that folder to a flash disk or another computer. Do this every week at least.
echo.
pause
