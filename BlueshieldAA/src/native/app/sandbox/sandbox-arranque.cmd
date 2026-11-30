@echo off
rem Se ejecuta SOLO dentro de Windows Sandbox (maquina desechable y sin red).
copy /y C:\bs\in\sandbox-monitor.ps1 C:\Users\WDAGUtilityAccount\bs-monitor.ps1 >nul
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\Users\WDAGUtilityAccount\bs-monitor.ps1
