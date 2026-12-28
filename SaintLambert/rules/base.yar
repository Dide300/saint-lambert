/*
  Règles de base Saint-Lambert — volontairement peu nombreuses et à faible taux de faux positifs.
  meta.severity : "élevée" | "moyenne" | "faible"
  Ajoutez vos propres fichiers .yar dans ce dossier puis « Recharger les règles YARA ».
*/

rule EICAR_Test_File
{
    meta:
        description = "Fichier de test antivirus EICAR (inoffensif)"
        severity = "faible"
    strings:
        $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
    condition:
        $e and filesize < 256
}

rule PowerShell_Download_Execute
{
    meta:
        description = "Script qui télécharge puis exécute du code PowerShell"
        severity = "élevée"
    strings:
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadData" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "Net.WebClient" ascii wide nocase
        $dl5 = "Start-BitsTransfer" ascii wide nocase
        $ex1 = "IEX" ascii wide
        $ex2 = "Invoke-Expression" ascii wide nocase
        $ex3 = "[Reflection.Assembly]::Load" ascii wide nocase
    condition:
        filesize < 2MB and 1 of ($dl*) and 1 of ($ex*)
}

rule PowerShell_Encoded_Hidden
{
    meta:
        description = "Lancement PowerShell caché avec commande encodée"
        severity = "élevée"
    strings:
        $ps = "powershell" ascii wide nocase
        $enc = /\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{40,}/ ascii wide nocase
        $hid = /-w(indowstyle)?\s+h(idden)?/ ascii wide nocase
    condition:
        filesize < 5MB and $ps and $enc and $hid
}

rule LNK_Launching_Script_Host
{
    meta:
        description = "Raccourci .lnk qui lance PowerShell, mshta ou cmd (vecteur fréquent par e-mail)"
        severity = "élevée"
    strings:
        $s1 = "powershell" ascii wide nocase
        $s2 = "mshta" ascii wide nocase
        $s3 = "cmd.exe /c" ascii wide nocase
        $s4 = "wscript" ascii wide nocase
    condition:
        uint32(0) == 0x0000004C and filesize < 100KB and 1 of them
}

rule HTA_Shell_Execution
{
    meta:
        description = "Application HTA qui exécute des commandes système"
        severity = "élevée"
    strings:
        $hta = "<HTA:APPLICATION" ascii nocase
        $a1 = "WScript.Shell" ascii nocase
        $a2 = "Shell.Application" ascii nocase
        $a3 = ".Run(" ascii nocase
        $a4 = "ShellExecute" ascii nocase
    condition:
        filesize < 2MB and $hta and 2 of ($a*)
}

rule JS_VBS_Dropper
{
    meta:
        description = "Script JS/VBS qui télécharge et lance un fichier"
        severity = "élevée"
    strings:
        $http1 = "MSXML2.XMLHTTP" ascii nocase
        $http2 = "WinHttp.WinHttpRequest" ascii nocase
        $stream = "ADODB.Stream" ascii nocase
        $run1 = "WScript.Shell" ascii nocase
        $run2 = "Shell.Application" ascii nocase
    condition:
        filesize < 1MB and 1 of ($http*) and $stream and 1 of ($run*)
}

rule Office_Macro_AutoExec_Shell
{
    meta:
        description = "Document Office avec macro automatique qui lance des commandes"
        severity = "moyenne"
    strings:
        $auto1 = "AutoOpen" ascii nocase
        $auto2 = "Document_Open" ascii nocase
        $auto3 = "Workbook_Open" ascii nocase
        $auto4 = "Auto_Open" ascii nocase
        $cmd1 = "Shell" ascii
        $cmd2 = "WScript.Shell" ascii nocase
        $cmd3 = "CreateObject" ascii nocase
        $vba = "vbaProject.bin" ascii
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
    condition:
        filesize < 20MB and ($vba or $ole at 0) and 1 of ($auto*) and 2 of ($cmd*)
}

rule Archive_Contains_Script_Or_Shortcut
{
    meta:
        description = "Archive ZIP contenant un script Windows ou un raccourci (pièce jointe piégée typique)"
        severity = "moyenne"
    strings:
        $zip = { 50 4B 03 04 }
        $n1 = /\.(jse|vbs|vbe|wsf|hta|lnk|scr)(PK|\x00|\x01|\x02)/ ascii nocase
    condition:
        $zip at 0 and filesize < 5MB and $n1
}
