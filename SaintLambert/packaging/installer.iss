; Inno Setup 6.3+ — installateur de Saint-Lambert
; Compilé par build.ps1 (ISCC.exe /DAppVersion=x.y.z installer.iss)

#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif

[Setup]
AppId={{8F3C2A51-6B7E-4D2A-9C1E-5A4B3D2E1F60}
AppName=Saint-Lambert
AppVersion={#AppVersion}
AppVerName=Saint-Lambert {#AppVersion}
AppPublisher=Serge — Liège
DefaultDirName={autopf}\Saint-Lambert
DefaultGroupName=Saint-Lambert
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename=SaintLambert-Setup-{#AppVersion}
SetupIconFile=..\assets\saintlambert.ico
UninstallDisplayIcon={app}\SaintLambert.exe
UninstallDisplayName=Saint-Lambert
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "autostart"; Description: "Démarrer Saint-Lambert avec Windows"
Name: "sendto";    Description: "Ajouter « Saint-Lambert - analyser » au menu clic droit > Envoyer vers"
Name: "defender";  Description: "Appliquer le profil « Defender épuré » (recommandé)"

[InstallDelete]
; Avant de copier la nouvelle version : on retire les bibliothèques de l'ancienne, pour qu'aucun fichier
; devenu inutile (module supprimé, ancienne version de Python ou d'une bibliothèque) ne reste sur le disque.
Type: filesandordirs; Name: "{app}\_internal"

[UninstallDelete]
; À la désinstallation : plus aucun fichier dans Program Files (vos réglages et votre historique restent
; dans %APPDATA%\SaintLambert, à supprimer vous-même si vous le souhaitez).
Type: filesandordirs; Name: "{app}"

[Files]
Source: "..\dist\SaintLambert\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\README.md"; DestDir: "{app}"; DestName: "LISEZMOI.md"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Saint-Lambert"; Filename: "{app}\SaintLambert.exe"
Name: "{autoprograms}\Saint-Lambert — Réglages"; Filename: "{app}\SaintLambert.exe"; Parameters: "settings"

[Run]
; Profil Defender : l'installateur est déjà administrateur ; le mode anti-ransomware actuel est conservé
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\Defender\Defender-Epure.ps1"" -RansomwareMode Keep"; \
  Flags: runhidden waituntilterminated; Tasks: defender; Check: not WizardSilent; StatusMsg: "Réglage de Microsoft Defender…"
; Anti-rançongiciel de Defender : Saint-Lambert doit pouvoir écrire dans Documents / Bureau / Images
; (restauration de sauvegarde, quarantaine). Sans effet si Defender n'est pas l'antivirus actif.
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Add-MpPreference -ControlledFolderAccessAllowedApplications '{app}\SaintLambert.exe','{app}\saintlambert-cli.exe' -ErrorAction SilentlyContinue"""; \
  Flags: runhidden waituntilterminated; StatusMsg: "Autorisation auprès de l'anti-rançongiciel…"
; Réglages propres à l'utilisateur (clé Run, Envoyer vers) : exécutés SANS droits élevés
Filename: "{app}\SaintLambert.exe"; Parameters: "setup-user {code:UserSetupArgs}"; \
  Flags: runasoriginaluser waituntilterminated; Check: not WizardSilent; StatusMsg: "Intégration à Windows…"
Filename: "{app}\SaintLambert.exe"; Description: "Lancer Saint-Lambert"; \
  Flags: nowait postinstall skipifsilent runasoriginaluser
; Mise à jour automatique (mode silencieux) : relance Saint-Lambert à la fin
Filename: "{app}\SaintLambert.exe"; Flags: nowait runasoriginaluser; Check: WizardSilent
Filename: "{app}\SaintLambert.exe"; Parameters: "settings"; Description: "Ouvrir les réglages"; \
  Flags: nowait postinstall skipifsilent runasoriginaluser unchecked

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM SaintLambert.exe"; Flags: runhidden; RunOnceId: "StopSaintLambert"
Filename: "{app}\SaintLambert.exe"; Parameters: "setup-user --remove"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveUserSetup"
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Remove-MpPreference -ControlledFolderAccessAllowedApplications '{app}\SaintLambert.exe','{app}\saintlambert-cli.exe' -ErrorAction SilentlyContinue"""; \
  Flags: runhidden waituntilterminated; RunOnceId: "RemoveCfaAllow"

[Code]
{ Ferme Saint-Lambert (icône, réglages, alertes) avant de remplacer ses fichiers }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /T /IM SaintLambert.exe', '', SW_HIDE,
       ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /T /IM saintlambert-cli.exe', '', SW_HIDE,
       ewWaitUntilTerminated, ResultCode);
  Sleep(800);   { laisse Windows libérer les fichiers }
  Result := '';
end;

function UserSetupArgs(Param: String): String;
begin
  if WizardIsTaskSelected('autostart') then Result := '--autostart on' else Result := '--autostart off';
  if WizardIsTaskSelected('sendto') then Result := Result + ' --sendto on' else Result := Result + ' --sendto off';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    MsgBox('Saint-Lambert est désinstallé.' + #13#10 + #13#10 +
           'Vos réglages Microsoft Defender restent en place (votre PC reste protégé).' + #13#10 +
           'Votre configuration et votre historique sont conservés dans %APPDATA%\SaintLambert.',
           mbInformation, MB_OK);
end;
