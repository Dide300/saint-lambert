# Retire l'intégration Windows et arrête Saint-Lambert (installation « développeur » par install.ps1).
# Pour la version installée par SaintLambert-Setup.exe : Paramètres > Applications > Saint-Lambert.
# Les journaux et la configuration restent dans %APPDATA%\SaintLambert.
$venvPy = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$launcher = Join-Path $PSScriptRoot 'SaintLambert.pyw'

Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" |
    Where-Object { $_.CommandLine -like '*saintlambert*' -or $_.CommandLine -like '*SaintLambert.pyw*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; Write-Host "Arrêté : PID $($_.ProcessId)" }

if (Test-Path $venvPy) { & $venvPy $launcher setup-user --remove }

$links = @(
    (Join-Path ([Environment]::GetFolderPath('Startup'))  'Saint-Lambert.lnk'),
    (Join-Path ([Environment]::GetFolderPath('SendTo'))   'Saint-Lambert - analyser.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Programs')) 'Saint-Lambert.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Programs')) 'Saint-Lambert — Réglages.lnk')
)
foreach ($l in $links) { if (Test-Path $l) { Remove-Item $l; Write-Host "Supprimé : $l" } }
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'Saint-Lambert' -ErrorAction SilentlyContinue
Write-Host 'Saint-Lambert désinstallé (le dossier du programme peut être supprimé).' -ForegroundColor Green
