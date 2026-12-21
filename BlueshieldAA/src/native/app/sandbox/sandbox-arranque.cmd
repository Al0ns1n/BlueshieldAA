@echo off
rem Se ejecuta SOLO dentro de Windows Sandbox (maquina desechable y sin red).
rem Windows 11: carpetas en C:\bs\bs-in y C:\bs\bs-out.
rem Windows 10: en el Escritorio del entorno aislado (bs-in y bs-out).
set "BSIN=%~dp0"
if "%BSIN:~-1%"=="\" set "BSIN=%BSIN:~0,-1%"
for %%I in ("%BSIN%\..") do set "BSBASE=%%~fI"
set "BSOUT=%BSBASE%\bs-out"
echo arranque > "%BSOUT%\progreso.txt"
copy /y "%BSIN%\sandbox-monitor.ps1" "%USERPROFILE%\bs-monitor.ps1" >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%USERPROFILE%\bs-monitor.ps1" -In "%BSIN%" -Out "%BSOUT%" 2> "%BSOUT%\errores.txt"
