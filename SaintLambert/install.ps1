<#
  Installation de Saint-Lambert (utilisateur courant, pas besoin d'administrateur)
  - environnement virtuel .venv + dépendances
  - clé MalwareBazaar (optionnelle)
  - démarrage automatique avec Windows (clé Run)
  - entrée « Saint-Lambert - analyser » dans le menu clic droit > Envoyer vers
#>
param([switch]$NoAutostart, [switch]$NoSendTo)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

Write-Host '== Installation de Saint-Lambert ==' -ForegroundColor White

$py = Get-Command py -ErrorAction SilentlyContinue
$pyCmd = if ($py) { @('py', '-3') } else { @('python') }
& $pyCmd[0] $pyCmd[1..9] --version
if ($LASTEXITCODE -ne 0) { throw 'Python 3.10+ introuvable. Installez-le depuis python.org (cochez « Add to PATH »).' }

if (-not (Test-Path '.venv')) {
    Write-Host 'Création de l''environnement virtuel...'
    & $pyCmd[0] $pyCmd[1..9] -m venv .venv
}
$venvPy  = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$venvPyw = Join-Path $PSScriptRoot '.venv\Scripts\pythonw.exe'

& $venvPy -m pip install --upgrade pip --quiet
& $venvPy -m pip install -r requirements.txt --quiet
if ($LASTEXITCODE -ne 0) { throw 'Échec de l''installation des dépendances.' }

$launcher = Join-Path $PSScriptRoot 'SaintLambert.pyw'
& $venvPy $launcher rules

$key = Read-Host 'Clé Auth-Key abuse.ch pour MalwareBazaar (Entrée pour passer, ajoutable plus tard)'
if ($key) { & $venvPy $launcher config --set-key $key | Out-Null; Write-Host 'Clé enregistrée.' -ForegroundColor Green }

# Arrêt d'une version précédente éventuellement lancée
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" |
    Where-Object { $_.CommandLine -like '*saintlambert*' -or $_.CommandLine -like '*SaintLambert.pyw*' } |
    Where-Object { $_.ProcessId -ne $PID } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

$icon = Join-Path $PSScriptRoot 'assets\saintlambert.ico'

# Démarrage automatique (clé Run) et menu « Envoyer vers » : gérés par l'application elle-même,
# exactement comme les interrupteurs de la fenêtre de réglages
$autostart = if ($NoAutostart) { 'off' } else { 'on' }
$sendto = if ($NoSendTo) { 'off' } else { 'on' }
& $venvPy $launcher setup-user --autostart $autostart --sendto $sendto

# Menu Démarrer
$shell = New-Object -ComObject WScript.Shell
function New-Shortcut($path, $arguments, $desc) {
    $s = $shell.CreateShortcut($path)
    $s.TargetPath = $venvPyw
    $s.Arguments = $arguments
    $s.WorkingDirectory = $PSScriptRoot
    $s.Description = $desc
    $s.IconLocation = $icon
    $s.Save()
    Write-Host "Raccourci : $path" -ForegroundColor Green
}
$programs = [Environment]::GetFolderPath('Programs')
New-Shortcut (Join-Path $programs 'Saint-Lambert.lnk') "`"$launcher`"" 'Saint-Lambert'
New-Shortcut (Join-Path $programs 'Saint-Lambert — Réglages.lnk') "`"$launcher`" settings" 'Réglages de Saint-Lambert'

Write-Host "`nLancement de Saint-Lambert..." -ForegroundColor White
Start-Process $venvPyw -ArgumentList "`"$launcher`"" -WorkingDirectory $PSScriptRoot
Write-Host 'Terminé. Double-cliquez sur le bouclier (zone de notification, flèche ^) pour ouvrir les réglages.' -ForegroundColor Green
