@echo off
rem Double-clic : applique les réglages Defender épuré (demande l'élévation).
rem Pour l'état : Lancer-Defender-Epure.cmd Status   -   pour annuler : Lancer-Defender-Epure.cmd Restore
set MODE=%1
if "%MODE%"=="" set MODE=Apply
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Defender-Epure.ps1" -Mode %MODE%
