<#
  Construit SaintLambert-Setup-x.y.z.exe

  Prérequis (une seule fois) :
    - Python 3.10+ (python.org)
    - Inno Setup 6.3+ :  winget install JRSoftware.InnoSetup

  Utilisation :
    powershell -ExecutionPolicy Bypass -File .\build.ps1             # EXE + installateur
    powershell -ExecutionPolicy Bypass -File .\build.ps1 -NoInstaller # seulement dist\SaintLambert\
#>
param([switch]$NoInstaller)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$version = ([regex]::Match((Get-Content 'saintlambert\__init__.py' -Raw), '__version__\s*=\s*"([^"]+)"')).Groups[1].Value
if (-not $version) { throw 'Version introuvable dans saintlambert\__init__.py' }
Write-Host "== Construction de Saint-Lambert $version ==" -ForegroundColor White

# --- 1. Environnement de construction séparé (ne touche pas au .venv de développement)
$venv = Join-Path $PSScriptRoot '.venv-build'
if (-not (Test-Path $venv)) {
    $py = if (Get-Command py -ErrorAction SilentlyContinue) { @('py', '-3') } else { @('python') }
    & $py[0] $py[1..9] -m venv $venv
}
$python = Join-Path $venv 'Scripts\python.exe'
& $python -m pip install --upgrade pip --quiet
& $python -m pip install -r requirements.txt "pyinstaller>=6.6" --quiet
if ($LASTEXITCODE -ne 0) { throw 'Échec de l''installation des dépendances' }

# --- 2. Métadonnées de version des .exe (fichiers écrits en UTF-8 SANS BOM : PyInstaller les lit tels quels)
$parts = ($version.Split('.') + @('0', '0', '0'))[0..3] -join ', '
$vi = Get-Content 'packaging\version_info.txt' -Raw -Encoding UTF8
$vi = $vi -replace '\(1, 1, 0, 0\)', "($parts)" -replace "'1\.1\.0'", "'$version'"
New-Item -ItemType Directory -Force -Path 'build' | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding $false
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'build\version_info.txt'), $vi, $utf8)
Copy-Item 'packaging\saintlambert.spec' 'build\saintlambert.spec' -Force   # SPECPATH = build\ -> ROOT = SaintLambert\
$specBuild = Join-Path $PSScriptRoot 'build\saintlambert.spec'

# --- 3. PyInstaller
Write-Host 'PyInstaller...' -ForegroundColor White
& $python -m PyInstaller --noconfirm --clean --distpath dist --workpath build\pyinstaller $specBuild
if ($LASTEXITCODE -ne 0) { throw 'Échec de PyInstaller' }
Copy-Item -Recurse -Force -Path '..\Defender' -Destination 'dist\SaintLambert\Defender'

# Contrôle rapide de l'exécutable console
& 'dist\SaintLambert\saintlambert-cli.exe' rules
if ($LASTEXITCODE -ne 0) { Write-Warning 'Les règles YARA ne se chargent pas dans l''exécutable' }

if ($NoInstaller) { Write-Host "Terminé : dist\SaintLambert\" -ForegroundColor Green; return }

# --- 4. Inno Setup
$iscc = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) {
    Write-Warning 'Inno Setup introuvable. Installez-le avec :  winget install JRSoftware.InnoSetup'
    Write-Host "Les exécutables sont prêts dans dist\SaintLambert\" -ForegroundColor Yellow
    return
}
Write-Host 'Inno Setup...' -ForegroundColor White
& $iscc /Qp "/DAppVersion=$version" 'packaging\installer.iss'
if ($LASTEXITCODE -ne 0) { throw 'Échec d''Inno Setup' }

$setup = Join-Path $PSScriptRoot "dist\SaintLambert-Setup-$version.exe"
Write-Host "`nInstallateur prêt : $setup" -ForegroundColor Green
Write-Host ("Taille : {0:N1} Mo" -f ((Get-Item $setup).Length / 1MB))
