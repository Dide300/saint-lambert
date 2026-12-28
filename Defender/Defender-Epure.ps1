<#
.SYNOPSIS
    Defender épuré — protection maximale, exclusions dev ciblées, zéro notification inutile.

.DESCRIPTION
    Modes :
      Apply   (défaut) applique les réglages (sauvegarde l'état d'origine au premier passage)
      Status  affiche l'état actuel de Defender
      Restore revient aux réglages d'origine sauvegardés et retire ce que ce script a ajouté

.PARAMETER DevFolders
    Dossiers de développement à exclure de l'analyse en temps réel (ex. C:\Dev).
    Conseil : un Dev Drive (ReFS + mode performance) est préférable à une exclusion pure.

.PARAMETER RansomwareMode
    Accès contrôlé aux dossiers (anti-ransomware) : Keep (défaut), AuditMode, Enabled, Disabled.
    Keep conserve le mode actuel ; s'il est désactivé, il passe en AuditMode.
    Commencez en AuditMode une semaine, consultez les journaux, puis passez à Enabled.

.PARAMETER NoExclusions
    N'ajoute aucune exclusion (Docker, Ollama, dossiers dev).

.PARAMETER DryRun
    Affiche ce qui serait fait sans rien modifier.

.EXAMPLE
    .\Defender-Epure.ps1
    .\Defender-Epure.ps1 -DevFolders 'C:\Dev','D:\Projets' -RansomwareMode Enabled
    .\Defender-Epure.ps1 -Mode Status
    .\Defender-Epure.ps1 -Mode Restore
#>
[CmdletBinding()]
param(
    [ValidateSet('Apply', 'Status', 'Restore')]
    [string]$Mode = 'Apply',
    [string[]]$DevFolders = @(),
    [ValidateSet('Keep', 'Enabled', 'AuditMode', 'Disabled')]
    [string]$RansomwareMode = 'Keep',
    [switch]$NoExclusions,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$StateDir   = Join-Path $env:ProgramData 'DefenderEpure'
$BackupFile = Join-Path $StateDir 'backup-origine.json'
$StateFile  = Join-Path $StateDir 'ajouts.json'
$LogFile    = Join-Path $StateDir ("journal-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))

# ---------------------------------------------------------------- élévation
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
# -DevFolders peut arriver sous forme "C:\Dev,D:\Projets" (relance élevée) : on découpe
$DevFolders = @($DevFolders | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ })
if (-not $isAdmin) {
    Write-Host 'Droits administrateur requis : relance élevée...' -ForegroundColor Yellow
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$PSCommandPath`"", '-Mode', $Mode, '-RansomwareMode', $RansomwareMode)
    if ($DevFolders.Count) { $argList += '-DevFolders'; $argList += ($DevFolders | ForEach-Object { "`"$_`"" }) -join ',' }
    if ($NoExclusions) { $argList += '-NoExclusions' }
    if ($DryRun) { $argList += '-DryRun' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit
}

New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

function Log([string]$msg, [string]$color = 'Gray') {
    Write-Host $msg -ForegroundColor $color
    Add-Content -Path $LogFile -Value ("{0:HH:mm:ss} {1}" -f (Get-Date), $msg)
}

# ---------------------------------------------------------------- réglages
# Valeurs cibles de Set-MpPreference
$Target = [ordered]@{
    DisableRealtimeMonitoring          = $false
    DisableBehaviorMonitoring          = $false
    DisableIOAVProtection              = $false   # fichiers téléchargés / pièces jointes
    DisableScriptScanning              = $false
    DisableArchiveScanning             = $false
    DisableEmailScanning               = $false
    DisableRemovableDriveScanning      = $false
    DisableBlockAtFirstSeen            = $false
    MAPSReporting                      = 'Advanced'         # protection cloud
    SubmitSamplesConsent               = 'SendSafeSamples'  # jamais de documents personnels
    CloudBlockLevel                    = 'High'
    CloudExtendedTimeout               = 50                 # secondes d'analyse cloud max
    PUAProtection                      = 'Enabled'          # logiciels indésirables (adware, bundles)
    EnableNetworkProtection            = 'Enabled'          # bloque domaines malveillants
    EnableControlledFolderAccess       = $RansomwareMode    # anti-ransomware
    CheckForSignaturesBeforeRunningScan = $true
    SignatureUpdateInterval            = 4                  # heures
    ScanAvgCPULoadFactor               = 30                 # % CPU max en analyse planifiée
    EnableLowCpuPriority               = $true
}

# Règles ASR (Attack Surface Reduction) : GUID -> action
# Audit pour les deux règles qui gênent un poste de développeur.
$AsrRules = [ordered]@{
    '56a863a9-875e-4185-98a7-b882c64b5ce5' = @('Enabled',   'Pilotes signés vulnérables exploités')
    '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = @('Enabled',   'Adobe Reader : processus enfants')
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = @('Enabled',   'Office : processus enfants')
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = @('Enabled',   'Vol d''identifiants LSASS')
    'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = @('Enabled',   'Exécutables depuis e-mail / webmail')
    '01443614-cd74-433a-b99e-2ecdc07bfc25' = @('AuditMode', 'Exécutables rares/récents (audit : vos builds)')
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = @('Enabled',   'Scripts obfusqués')
    'd3e037e1-3eb8-44c8-a917-57927947596d' = @('Enabled',   'JS/VBS lançant un exécutable téléchargé')
    '3b576869-a4ec-4529-8536-b80a7769e899' = @('Enabled',   'Office : création de contenu exécutable')
    '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = @('Enabled',   'Office : injection de code')
    '26190899-1602-49e8-8b27-eb1d0a1ce869' = @('Enabled',   'Outlook : processus enfants')
    'e6db77e5-3df2-4cf1-b95a-636979351e5b' = @('Enabled',   'Persistance via abonnement WMI')
    'd1e49aac-8f56-4280-b9ba-993a6d77406c' = @('AuditMode', 'Processus via PsExec/WMI (audit : outils admin)')
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = @('Enabled',   'Exécutables non signés depuis USB')
    '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = @('Enabled',   'Macros Office : appels API Win32')
    'c1db55ab-c21a-4637-bb3f-a12568109d35' = @('Enabled',   'Protection avancée anti-ransomware')
}

function Get-ExclusionPlan {
    $paths = @(
        (Join-Path $env:LOCALAPPDATA 'Docker\wsl'),          # disques virtuels Docker (vhdx)
        (Join-Path $env:ProgramData  'DockerDesktop'),
        (Join-Path $env:USERPROFILE  '.ollama\models')        # modèles Ollama (fichiers de plusieurs Go)
    ) + $DevFolders
    $procs = @('ollama.exe', 'ollama app.exe', 'com.docker.backend.exe', 'com.docker.build.exe')
    [pscustomobject]@{
        Paths     = @($paths | Where-Object { $_ -and (Test-Path $_) })
        Missing   = @($paths | Where-Object { $_ -and -not (Test-Path $_) })
        Processes = $procs
    }
}

# Applications autorisées à écrire dans les dossiers protégés (anti-ransomware)
function Get-AllowedApps {
    $candidates = @(
        "$env:LOCALAPPDATA\Programs\Microsoft VS Code\Code.exe",
        "$env:ProgramFiles\Microsoft VS Code\Code.exe",
        "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe",
        "$env:ProgramFiles\Docker\Docker\resources\com.docker.backend.exe",
        "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe",
        "$env:LOCALAPPDATA\Programs\Ollama\ollama app.exe",
        "$env:ProgramFiles\Git\cmd\git.exe",
        "$env:ProgramFiles\Git\mingw64\bin\git.exe",
        "$env:ProgramFiles\nodejs\node.exe"
    )
    $py = Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python*.exe" -ErrorAction SilentlyContinue
    @($candidates + ($py | ForEach-Object FullName) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)
}

# Notifications : garder les alertes de menace, couper le reste
$NotifKeys = @(
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications'; Name = 'DisableEnhancedNotifications'; Value = 1 },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows Defender Security Center\Virus and threat protection'; Name = 'SummaryNotificationDisabled'; Value = 1 },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows Defender Security Center\Virus and threat protection'; Name = 'NoActionNotificationDisabled'; Value = 1 },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows Defender Security Center\Virus and threat protection'; Name = 'FilesBlockedNotificationDisabled'; Value = 0 }
)

# ---------------------------------------------------------------- utilitaires
function Assert-DefenderActive {
    $s = Get-MpComputerStatus
    if ($s.AMRunningMode -ne 'Normal') {
        Log "Defender n'est pas l'antivirus principal (mode : $($s.AMRunningMode)). Désinstallez l'autre antivirus d'abord." Red
        exit 1
    }
    if (-not $s.IsTamperProtected) {
        Log "Protection contre les falsifications désactivée : activez-la dans Sécurité Windows > Protection contre virus > Gérer les paramètres." Yellow
    }
}

function Read-Registry($k) {
    try { (Get-ItemProperty -Path $k.Path -Name $k.Name -ErrorAction Stop).($k.Name) } catch { $null }
}

function Save-OriginalBackup {
    if (Test-Path $BackupFile) { Log "Sauvegarde d'origine déjà présente : $BackupFile" DarkGray; return }
    $p = Get-MpPreference
    $prefs = [ordered]@{}
    foreach ($k in $Target.Keys) { $prefs[$k] = $p.$k }
    $reg = foreach ($k in $NotifKeys) { [ordered]@{ Path = $k.Path; Name = $k.Name; Value = (Read-Registry $k) } }
    ([ordered]@{
        Date        = (Get-Date).ToString('s')
        Preferences = $prefs
        Registry    = @($reg)
        AsrIds      = @(if ($p.AttackSurfaceReductionRules_Ids) { $p.AttackSurfaceReductionRules_Ids })
        AsrActions  = @(if ($p.AttackSurfaceReductionRules_Ids) { $p.AttackSurfaceReductionRules_Actions })
    }) | ConvertTo-Json -Depth 5 | Set-Content -Path $BackupFile -Encoding UTF8
    Log "État d'origine sauvegardé : $BackupFile" Green
}

function Invoke-Step([string]$StepLabel, [scriptblock]$StepAction) {
    if ($DryRun) { Log "[simulation] $StepLabel" Cyan; return $true }
    try { & $StepAction; Log "  OK   $StepLabel" Green; return $true }
    catch { Log "  ÉCHEC $StepLabel — $($_.Exception.Message)" Red; return $false }
}

# ---------------------------------------------------------------- modes
function Invoke-Apply {
    Log '=== Defender épuré : application ===' White
    Assert-DefenderActive
    if (-not $DryRun) { Save-OriginalBackup }

    $added = [ordered]@{ ExclusionPath = @(); ExclusionProcess = @(); AllowedApps = @(); AsrIds = @() }
    $current = Get-MpPreference

    if ($RansomwareMode -eq 'Keep') {
        if ([int]$current.EnableControlledFolderAccess -eq 0) {
            $Target['EnableControlledFolderAccess'] = 'AuditMode'
            $script:RansomwareMode = 'AuditMode'
        } else {
            $Target.Remove('EnableControlledFolderAccess')
            Log "Anti-ransomware : mode actuel conservé" DarkGray
        }
    }

    Log '-- Protection' White
    foreach ($k in $Target.Keys) {
        $v = $Target[$k]
        Invoke-Step "$k = $v" { $h = @{ $k = $v }; Set-MpPreference @h } | Out-Null
    }

    Log '-- Règles ASR' White
    $existing = @($current.AttackSurfaceReductionRules_Ids)
    foreach ($id in $AsrRules.Keys) {
        $asrAction, $asrLabel = $AsrRules[$id]
        $ok = Invoke-Step "$asrLabel -> $asrAction" {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions $asrAction
        }
        if ($ok -and $existing -notcontains $id) { $added.AsrIds += $id }
    }

    if (-not $NoExclusions) {
        Log '-- Exclusions (Docker, Ollama, dev)' White
        $plan = Get-ExclusionPlan
        foreach ($path in $plan.Paths) {
            if (@($current.ExclusionPath) -contains $path) { Log "  déjà  $path" DarkGray; continue }
            if (Invoke-Step "Exclusion dossier : $path" { Add-MpPreference -ExclusionPath $path }) { $added.ExclusionPath += $path }
        }
        foreach ($m in $plan.Missing) { Log "  absent (ignoré) $m" DarkGray }
        foreach ($proc in $plan.Processes) {
            if (@($current.ExclusionProcess) -contains $proc) { continue }
            if (Invoke-Step "Exclusion processus : $proc" { Add-MpPreference -ExclusionProcess $proc }) { $added.ExclusionProcess += $proc }
        }
    }

    if ($RansomwareMode -ne 'Disabled') {
        Log '-- Applications autorisées (anti-ransomware)' White
        foreach ($app in Get-AllowedApps) {
            if (@($current.ControlledFolderAccessAllowedApplications) -contains $app) { continue }
            if (Invoke-Step "Autoriser : $app" { Add-MpPreference -ControlledFolderAccessAllowedApplications $app }) { $added.AllowedApps += $app }
        }
    }

    Log '-- Notifications (alertes de menace conservées)' White
    foreach ($k in $NotifKeys) {
        Invoke-Step "$($k.Name) = $($k.Value)" {
            if (-not (Test-Path $k.Path)) { New-Item -Path $k.Path -Force | Out-Null }
            New-ItemProperty -Path $k.Path -Name $k.Name -Value $k.Value -PropertyType DWord -Force | Out-Null
        } | Out-Null
    }

    if (-not $DryRun) {
        # Fusion avec les ajouts d'un passage précédent
        if (Test-Path $StateFile) {
            $prev = Get-Content $StateFile -Raw | ConvertFrom-Json
            foreach ($key in @($added.Keys)) { $added[$key] = @(@($prev.$key) + $added[$key] | Where-Object { $_ } | Select-Object -Unique) }
        }
        $added | ConvertTo-Json -Depth 4 | Set-Content -Path $StateFile -Encoding UTF8

        Log '-- Mise à jour des signatures' White
        Invoke-Step 'Update-MpSignature' { Update-MpSignature } | Out-Null
    }

    Log "`nTerminé. Journal : $LogFile" Green
    if ($RansomwareMode -eq 'AuditMode') {
        Log "Anti-ransomware en mode audit : après une semaine sans blocage gênant, relancez avec -RansomwareMode Enabled." Yellow
    }
    Show-Status
}

function Invoke-Restore {
    Log '=== Defender épuré : restauration ===' White
    if (-not (Test-Path $BackupFile)) { Log "Aucune sauvegarde trouvée ($BackupFile)." Red; return }
    $b = Get-Content $BackupFile -Raw | ConvertFrom-Json

    foreach ($prop in $b.Preferences.PSObject.Properties) {
        if ($null -eq $prop.Value) { continue }
        Invoke-Step "$($prop.Name) = $($prop.Value)" { $h = @{ $prop.Name = $prop.Value }; Set-MpPreference @h } | Out-Null
    }

    if (Test-Path $StateFile) {
        $a = Get-Content $StateFile -Raw | ConvertFrom-Json
        foreach ($p in @($a.ExclusionPath))    { if ($p) { Invoke-Step "Retrait exclusion $p" { Remove-MpPreference -ExclusionPath $p } | Out-Null } }
        foreach ($p in @($a.ExclusionProcess)) { if ($p) { Invoke-Step "Retrait exclusion $p" { Remove-MpPreference -ExclusionProcess $p } | Out-Null } }
        foreach ($p in @($a.AllowedApps))      { if ($p) { Invoke-Step "Retrait autorisation $p" { Remove-MpPreference -ControlledFolderAccessAllowedApplications $p } | Out-Null } }
        foreach ($id in @($a.AsrIds))          { if ($id) { Invoke-Step "Retrait règle ASR $id" { Remove-MpPreference -AttackSurfaceReductionRules_Ids $id } | Out-Null } }
    }
    # Règles ASR qui existaient avant : remettre leur action d'origine
    for ($i = 0; $i -lt @($b.AsrIds).Count; $i++) {
        $id = @($b.AsrIds)[$i]; $act = @($b.AsrActions)[$i]
        if ($id) { Invoke-Step "Règle ASR d'origine $id -> $act" { Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions $act } | Out-Null }
    }

    foreach ($r in @($b.Registry)) {
        if ($null -eq $r.Value) {
            Invoke-Step "Suppression $($r.Name)" { Remove-ItemProperty -Path $r.Path -Name $r.Name -ErrorAction SilentlyContinue } | Out-Null
        } else {
            Invoke-Step "$($r.Name) = $($r.Value)" { New-ItemProperty -Path $r.Path -Name $r.Name -Value $r.Value -PropertyType DWord -Force | Out-Null } | Out-Null
        }
    }

    if (-not $DryRun) { Remove-Item $StateFile -ErrorAction SilentlyContinue }
    Log "Restauration terminée. (La sauvegarde d'origine est conservée : $BackupFile)" Green
}

function Show-Status {
    $s = Get-MpComputerStatus
    $p = Get-MpPreference
    $names = @{ 0 = 'Désactivé'; 1 = 'Activé'; 2 = 'Audit'; 6 = 'Avertir' }
    Write-Host "`n=== État de Microsoft Defender ===" -ForegroundColor White
    ([ordered]@{
        'Mode antivirus'                 = $s.AMRunningMode
        'Temps réel'                     = $s.RealTimeProtectionEnabled
        'Comportement'                   = $s.BehaviorMonitorEnabled
        'Protection falsification'       = $s.IsTamperProtected
        'Signatures (âge, jours)'        = $s.AntivirusSignatureAge
        'Dernière mise à jour'           = $s.AntivirusSignatureLastUpdated
        'Cloud (MAPS)'                   = $p.MAPSReporting
        'Niveau de blocage cloud'        = $p.CloudBlockLevel
        'PUA'                            = $names[[int]$p.PUAProtection]
        'Protection réseau'              = $names[[int]$p.EnableNetworkProtection]
        'Anti-ransomware'                = $names[[int]$p.EnableControlledFolderAccess]
        'Règles ASR'                     = @($p.AttackSurfaceReductionRules_Ids | Where-Object { $_ }).Count
        'Exclusions dossiers'            = @($p.ExclusionPath | Where-Object { $_ }).Count
        'Exclusions processus'           = @($p.ExclusionProcess | Where-Object { $_ }).Count
    }).GetEnumerator() | ForEach-Object { '{0,-28} {1}' -f $_.Key, $_.Value } | Write-Host

    $ids = @(); $acts = @()
    if ($p.AttackSurfaceReductionRules_Ids) {
        $ids = @($p.AttackSurfaceReductionRules_Ids); $acts = @($p.AttackSurfaceReductionRules_Actions)
    }
    if ($ids.Count) {
        Write-Host "`nRègles ASR :" -ForegroundColor White
        for ($i = 0; $i -lt $ids.Count; $i++) {
            if (-not $ids[$i]) { continue }
            $label = if ($AsrRules.Contains([string]$ids[$i])) { $AsrRules[[string]$ids[$i]][1] } else { $ids[$i] }
            Write-Host ('  {0,-8} {1}' -f $names[[int]$acts[$i]], $label)
        }
    }
    $recent = Get-MpThreatDetection -ErrorAction SilentlyContinue | Sort-Object InitialDetectionTime -Descending | Select-Object -First 5
    if ($recent) {
        Write-Host "`nDernières détections :" -ForegroundColor White
        $recent | ForEach-Object { Write-Host ('  {0:yyyy-MM-dd HH:mm}  {1}' -f $_.InitialDetectionTime, ($_.Resources -join ', ')) }
    }
}

switch ($Mode) {
    'Apply'   { Invoke-Apply }
    'Restore' { Invoke-Restore }
    'Status'  { Show-Status }
}
