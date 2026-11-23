@echo off
setlocal
cd /d "%~dp0"
echo BE6500 RN02 / 1.0.64 - FULL F19 UI + BUILT-IN V11 - PORTABLE build
 echo Building EXE and ZIP. This operation DOES NOT contact the router.
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0create_portable.ps1"
if errorlevel 1 goto failed
set "APP=%~dp0release\BE6500_RN02_1.0.64_Manager\BE6500_RN02_1.0.64_Manager.exe"
if not exist "%APP%" goto failed
echo.
echo BUILD COMPLETE.
echo Portable folder: release\BE6500_RN02_1.0.64_Manager
echo Portable ZIP: release\BE6500_RN02_1.0.64_Manager_FULL_PORTABLE_WIN64.zip
echo.
explorer.exe "%~dp0release"
pause
exit /b 0
:failed
echo BUILD FAILED. No router changes were made.
pause
exit /b 1
