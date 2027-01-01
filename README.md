# Antivirus « sans artifices » — Defender épuré + Saint-Lambert

Deux volets indépendants :

| Volet | Rôle | Droits |
|---|---|---|
| `Defender/` | Règle Microsoft Defender au maximum, exclusions dev, notifications réduites | Administrateur |
| `SaintLambert/` | Outil de barre des tâches + fenêtre de réglages : analyse à la demande, MalwareBazaar, YARA, surveillance des Téléchargements, pilotage de Defender | Utilisateur (une demande administrateur pour appliquer les réglages Defender) |

---

## 1. Defender épuré

**Lancer :** double-clic sur `Defender\Lancer-Defender-Epure.cmd` (accepter l'élévation), ou :

```powershell
cd Defender
.\Defender-Epure.ps1 -DryRun                      # simulation, rien n'est modifié
.\Defender-Epure.ps1                              # application
.\Defender-Epure.ps1 -DevFolders 'C:\Dev','D:\Projets'
.\Defender-Epure.ps1 -RansomwareMode Enabled      # après la période d'audit (défaut : Keep = conserve le mode actuel)
.\Defender-Epure.ps1 -Mode Status                 # état
.\Defender-Epure.ps1 -Mode Restore                # retour à l'état d'origine
```

**Ce qui est réglé**

- Temps réel, comportement, scripts, archives, e-mails, USB : activés
- Cloud : MAPS avancé, blocage « High », délai cloud de 50 s, blocage à première vue
- Échantillons : seulement les fichiers sûrs (jamais vos documents)
- PUA (adwares, bundles) et protection réseau : activés
- 16 règles ASR, dont 2 en audit car elles gênent le développement (exécutables rares, PsExec/WMI)
- Anti-ransomware (accès contrôlé aux dossiers) : le mode actuel est conservé, **Audit** s'il était désactivé, avec VS Code, Docker, Ollama, Git, Node et Python autorisés
- Exclusions (seulement si les dossiers existent) : `%LOCALAPPDATA%\Docker\wsl`, `%ProgramData%\DockerDesktop`, `%USERPROFILE%\.ollama\models`, et les processus `ollama.exe` et `com.docker.backend.exe`
- Notifications : les résumés et « aucune action » sont coupés, **les alertes de menace sont conservées**
- Signatures mises à jour toutes les 4 h, analyses planifiées limitées à 30 % du CPU

**Sécurité du script :** au premier passage, l'état d'origine est sauvegardé dans `C:\ProgramData\DefenderEpure\backup-origine.json` et chaque ajout est noté dans `ajouts.json`. `-Mode Restore` défait tout. Un journal est écrit à chaque exécution.

**À faire à la main (Windows l'interdit aux scripts) :** vérifier que la *Protection contre les falsifications* est activée (Sécurité Windows → Protection contre les virus et menaces → Gérer les paramètres).

**Remarques**

- Exclure des dossiers de code baisse la protection sur ces dossiers. Le **Dev Drive** de Windows 11 (Paramètres → Système → Stockage → Disques de développement) est une meilleure option : Defender y analyse en mode performance (asynchrone) sans exclusion totale.
- Sous Windows 11 Famille, les règles ASR fonctionnent via PowerShell, mais Microsoft ne les prend officiellement en charge que sur Pro/Entreprise. Vérifiez avec `-Mode Status`.
- Après une semaine en audit, consultez les blocages qui *auraient* eu lieu : Observateur d'événements → Journaux des applications et des services → Microsoft → Windows → Windows Defender → Operational (ID 1124 pour l'anti-ransomware, 1122 pour l'ASR).

---

## 2. Saint-Lambert (patron de Liège, protecteur de ton PC)

### Installation

**Version installée (recommandée) :** lancez `SaintLambert-Setup-x.y.z.exe`. L'assistant propose trois options : démarrage avec Windows, entrée « Envoyer vers » et application du profil Defender épuré. Le profil conserve le mode anti-ransomware actuel ; s'il est désactivé, il le passe en Audit. Désinstallation : Paramètres → Applications → Saint-Lambert. Vos réglages Defender restent alors en place.

**Version développeur (Python) :**

```powershell
cd SaintLambert
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

### Fenêtre de réglages

Double-cliquez sur le bouclier dans la zone de notification, ou ouvrez **Saint-Lambert — Réglages** dans le menu Démarrer.

| Page | Contenu |
|---|---|
| **Bilan de sécurité** | 16 points de contrôle de Windows (Defender, mises à jour, logiciels à jour, pilotes et BIOS, pare-feu, accès à distance, verrouillage des comptes, connexion non détournée, UAC, compte standard, intégrité de la mémoire, LSA, Secure Boot, BitLocker, SmartScreen, DNS4EU), score et bouton de correction pour chaque point |
| **Sauvegarde** | Copie **chiffrée** (AES-256-GCM : contenu, noms de fichiers et de dossiers) et **versionnée** de vos dossiers sur un disque USB externe, lancée **automatiquement au branchement** du disque ; un fichier inchangé n'est copié qu'une fois ; versions gardées : 14 jours, 8 semaines, 12 mois ; parcourir une version et restaurer la sélection (sans jamais écraser vos fichiers) ; vérification complète ; rappel si aucune sauvegarde depuis 7 jours |
| **Saint-Lambert** | Surveillance des téléchargements, rapport hebdomadaire, clé abuse.ch (bouton « Obtenir une clé gratuite »), quarantaine automatique, surveillance du démarrage, MalwareBazaar (clé + bouton Tester), règles YARA (dont YARA-Forge), démarrage avec Windows, menu Envoyer vers. Les changements sont **enregistrés immédiatement**. |
| **Defender** | État de la protection, mise à jour des signatures, protection réseau, PUA, cloud renforcé, échantillons, notifications, anti-ransomware (Désactivé / Audit / Activé), autoriser une application, profil complet ou restauration |
| **Règles ASR** | Les 16 règles, chacune réglable sur Désactivé / Audit / Activé, plus un bouton « Tout selon la recommandation » |
| **Exclusions** | Dossiers et processus exclus, applications autorisées par l'anti-ransomware (lecture et modification) |
| **Démarrage** | Tout ce qui se lance avec Windows (registre Run, dossiers Démarrage, tâches planifiées, services, extensions de navigateur) ; désactiver / réactiver |
| **Caméra et micro** | Qui les a utilisés et quand ; couper la caméra (périphérique désactivé) ou bloquer caméra et micro pour tous les programmes ; programmes autorisés |
| **Navigation** | Vérifier un lien (URLhaus) ; DNS4EU (Union européenne) : refuse les sites dangereux ; « Box », « DNS4EU » ou « DNS4EU + anti-pub », une demande administrateur, test automatique de la connexion |
| **Réseau** | Programmes qui se connectent à Internet (apprentissage 24 h, puis alerte pour tout nouveau programme non signé) ; serveurs malveillants connus (ThreatFox, Feodo Tracker) ; bloquer / débloquer via le pare-feu ; connexions actuelles |
| **Logiciels** | Mises à jour disponibles d'après winget ; tout mettre à jour, mettre à jour la sélection, ignorer un logiciel ; vérification quotidienne |
| **Quarantaine** | Fichiers isolés (restaurer, supprimer définitivement) et fichiers que vous avez autorisés |
| **Historique** | Toutes les analyses, avec un filtre « alertes seulement » et le détail au double-clic |

**Modifications Defender :** elles s'accumulent dans une **barre jaune** en bas de la fenêtre, puis s'appliquent toutes ensemble avec **une seule demande administrateur**. La commande est transmise en mémoire (`-EncodedCommand`) : aucun fichier temporaire modifiable n'est exécuté avec les droits élevés.

### Alertes et quarantaine

Quand un fichier dangereux arrive, ou qu'un programme s'ajoute au démarrage de Windows, une **fenêtre d'alertes** s'ouvre en bas à droite :

- **Fichier :** « Mettre en quarantaine », « Autoriser ce fichier » ou « Détails »
- **Programme au démarrage :** « Désactiver », « Autoriser » ou « Détails ». Pour une extension de navigateur, Saint-Lambert ouvre la page des extensions.

Rien n'est fait sans votre accord, sauf si vous activez la **quarantaine automatique**. Le bouclier reste rouge tant qu'une alerte attend. Les fichiers en quarantaine sont stockés brouillés dans `%APPDATA%\SaintLambert\quarantine` : ils ne peuvent ni s'ouvrir ni s'exécuter.

**Surveillance du démarrage :** au premier passage, tout ce qui démarre déjà devient la référence. Ensuite, chaque **nouvel** ajout est signalé (toutes les 5 minutes), ainsi que toute modification d'une entrée Run ou Démarrage. Les services installés dans `C:\Windows`, les tâches Windows `\SoftLanding\` (astuces et centre de notifications) et les nettoyages automatiques d'Edge sont listés mais jamais signalés. Les identifiants `{GUID}` qui changent régulièrement dans les noms sont ignorés : un renouvellement n'est pas un ajout. S'il y a plusieurs alertes de démarrage, un bouton « Tout autoriser » permet de les accepter en une fois. La désactivation est **réversible** depuis la page Démarrage.

### Bilan de sécurité

La première page des réglages vérifie les protections de Windows, **sans droits administrateur** (compatible compte standard) :

| Point | Ce qui est vérifié |
|---|---|
| Antivirus | Defender actif, temps réel, protection contre les falsifications, signatures de moins de 3 jours |
| Mises à jour Windows | Dernière mise à jour installée (hors signatures Defender), redémarrage en attente, mises à jour en pause |
| Logiciels à jour | Mises à jour disponibles d'après winget (page Logiciels) |
| Pare-feu | Profils domaine, privé et public (un pare-feu tiers déclaré est accepté) |
| Contrôle des comptes (UAC) | Activé, demande pour les administrateurs, bureau sécurisé |
| Compte au quotidien | Compte standard plutôt qu'administrateur |
| Intégrité de la mémoire / LSA | Isolation du noyau et protection des identifiants en mémoire |
| Démarrage sécurisé | UEFI et Secure Boot actifs |
| Chiffrement du disque | BitLocker, ou chiffrement de l'appareil sur Windows Famille (dont l'état « en attente d'activation ») |
| SmartScreen | Vérification des programmes téléchargés inconnus |
| DNS4EU | Navigation protégée active |

La barre des tâches refait ce bilan **toutes les 6 heures**. Si un point correct se dégrade (pare-feu coupé, Defender désactivé, DNS4EU remplacé…), une alerte s'ouvre. Elle se ferme toute seule une fois le point corrigé.

### Anti-intrusion

Les intrusions les plus répandues en 2026 passent par la victime elle-même. Saint-Lambert en déjoue trois :

- **ClickFix** : une fausse page (« Je ne suis pas un robot », « mise à jour requise ») copie en cachette une commande dans le presse-papiers et demande de la coller dans Exécuter (Win+R) ou le Terminal. Saint-Lambert repère la commande **dès qu'elle est copiée** et prévient avant qu'elle soit collée (« Vider le presse-papiers »).
- **Prise en main à distance** : alerte dès qu'AnyDesk, TeamViewer, Assistance rapide, RustDesk… démarre, l'outil favori des arnaques au faux conseiller. « Fermer » ou « C'est moi, autoriser ».
- **Attaques contre Defender** : alerte si une exclusion est ajoutée (« Retirer l'exclusion »), si une protection est coupée, et à chaque détection.

Le bilan de sécurité vérifie aussi que le Bureau à distance est fermé, que les comptes se verrouillent après plusieurs mauvais mots de passe, et que la connexion n'est pas détournée (fichier hosts, proxy).

### Rapport hebdomadaire

Chaque lundi à 9 h (ou au premier démarrage qui suit), Saint-Lambert ouvre une page qui résume la semaine : bilan de sécurité, alertes, fichiers analysés, clés USB, nouveaux programmes connectés, logiciels à mettre à jour, et surtout **ce qu'il reste à faire**. Les rapports sont rangés dans `%APPDATA%\SaintLambert\rapports-hebdo\`. Pour en obtenir un tout de suite : page Saint-Lambert → « Générer maintenant », ou menu de l'icône → « Rapport de la semaine ».

### Clé abuse.ch (gratuite)

Elle sert à MalwareBazaar (empreintes), URLhaus (liens) et ThreatFox (serveurs de pirates). Page Saint-Lambert → **« Obtenir une clé gratuite »** : connexion sur auth.abuse.ch (compte Google, GitHub, LinkedIn ou X), « Optional: Auth-Key » → Generate, puis collez la clé et cliquez sur « Tester ».

### Réseau et liens

- **Surveillance des connexions :** toutes les 10 s, Saint-Lambert lit dans Windows quels programmes sont connectés à Internet. Après 24 h d'apprentissage, tout **nouveau programme non signé** qui se connecte déclenche une alerte, avec « Bloquer l'accès Internet » (pare-feu Windows), « Autoriser » ou « Fermer le programme ».
- **Serveurs malveillants connus :** les adresses contactées sont comparées **sur le PC** aux listes ThreatFox et Feodo Tracker (abuse.ch), mises à jour toutes les 6 h. Aucune connexion n'est envoyée à l'extérieur.
- **Vérifier un lien :** page Navigation ou menu de l'icône. Le lien est comparé à URLhaus. Le lien d'origine de chaque téléchargement est aussi vérifié automatiquement.

URLhaus et ThreatFox utilisent la même clé Auth-Key abuse.ch que MalwareBazaar.

### Clés USB et disques externes

Dès qu'une clé USB, une carte SD ou un disque externe est branché :

1. **Pièges des virus USB :** `autorun.inf`, raccourcis qui lancent `cmd`, PowerShell, `rundll32`, `mshta`…, raccourcis à côté d'un dossier caché (le ver cache les vrais fichiers et les remplace par des raccourcis piégés).
2. **Programmes et scripts** (`.exe`, `.dll`, `.bat`, `.ps1`, `.vbs`, `.js`, `.lnk`, `.msi`, archives…) : mêmes vérifications que les téléchargements.
3. **Analyse Defender** de toute la clé (option, activée par défaut).

Rien n'est lancé depuis la clé. Réglages : page Saint-Lambert → « Clés USB et disques externes ».

### Logiciels à jour (winget)

La page **Logiciels** liste les mises à jour disponibles d'après winget et les installe en silence, une par une. Si un installateur a besoin des droits administrateur, Windows demande lui-même le mot de passe. Saint-Lambert vérifie chaque jour et prévient quand de nouvelles mises à jour apparaissent.

### Caméra et micro

Saint-Lambert lit toutes les 3 secondes le journal d'accès que Windows tient lui-même : c'est la source de l'icône « caméra utilisée » de la barre des tâches. Il n'installe aucun pilote. Dès qu'un programme **non autorisé** allume la caméra ou le micro, une alerte s'ouvre :

- **Couper la caméra :** la webcam est désactivée dans Windows (une demande administrateur), et aucun programme ne peut plus la voir. Pour le micro, **Bloquer le micro** refuse l'accès à tous les programmes.
- **Autoriser :** le programme ne sera plus signalé (visio, appels…).
- **Fermer le programme**

Tout se réactive depuis Réglages → Caméra et micro. Le survol de l'icône indique aussi qui utilise la caméra ou le micro en ce moment. Seule protection absolue : un cache physique sur la webcam.

### Barre des tâches

Couleur du bouclier : vert = surveillance active, gris = en pause, orange = analyse en cours, rouge = alerte.
Menu : Réglages, analyser un fichier ou un dossier (dans une fenêtre de résultats), analyse rapide Defender, surveillance marche/arrêt, mise à jour des signatures.

**Zéro bruit :** un fichier propre ne déclenche aucune notification, sauf si vous activez l'option correspondante.

### Ce qui est vérifié pour chaque fichier

1. **Heuristiques :** double extension (`facture.pdf.exe`), caractère d'inversion d'écriture dans le nom, exécutable déguisé (en-tête `MZ` dans un `.jpg` ou un `.pdf`)
2. **Origine :** URL de téléchargement lue dans le *Mark-of-the-Web*, enregistrée dans l'historique
3. **MalwareBazaar et URLhaus :** recherche par SHA-256, et vérification du lien de téléchargement. Seule l'empreinte est envoyée, jamais le fichier. Les résultats sont gardés en cache, et les fichiers inconnus sont revérifiés après 24 h.
4. **YARA :** les règles livrées, plus vos règles personnelles (`%APPDATA%\SaintLambert\rules`)
5. **Defender :** une analyse explicite lors des analyses manuelles

### Ligne de commande

Version installée : `saintlambert-cli.exe`. Version développeur : `.venv\Scripts\python SaintLambert.pyw`.

```powershell
saintlambert-cli scan C:\Users\Serge\Downloads -v
saintlambert-cli scan fichier.zip --no-defender --json
saintlambert-cli hash setup.exe
saintlambert-cli rules
saintlambert-cli posture          # bilan de sécurité
saintlambert-cli software         # logiciels à mettre à jour
saintlambert-cli network --refresh # connexions actuelles + listes de serveurs malveillants
saintlambert-cli link https://…    # vérifier un lien (URLhaus)
saintlambert-cli report           # rapport des 7 derniers jours
saintlambert-cli intrusion        # vérifier les gardes anti-intrusion
```

Code de sortie de `scan` : 0 si tout est propre, 1 si au moins un élément est à vérifier.

### Mises à jour automatiques

- **Règles YARA-Forge :** la sélection « core » de la communauté, avec peu de faux positifs. Elles sont téléchargées une fois par semaine, compilées à l'essai et appliquées seulement si tout se charge. Une règle dont le score est inférieur à 60 est ignorée.
- **Application :** chaque jour, Saint-Lambert regarde la dernière version publiée sur votre dépôt GitHub. Si elle est plus récente, il propose « Mettre à jour vers x.y.z » dans le menu de l'icône. L'installateur est téléchargé, son empreinte SHA-256 vérifiée, puis il s'installe en silence (une demande administrateur) et Saint-Lambert redémarre.

### Publier sur GitHub (construction automatique)

Le fichier `.github/workflows/release.yml` construit l'installateur sur les serveurs de GitHub :

- **À chaque `git push` :** tests et construction. L'installateur est téléchargeable dans l'onglet *Actions*.
- **À chaque étiquette `vX.Y.Z` :** publication d'une *Release* avec l'installateur et son empreinte. C'est elle que Saint-Lambert détecte.

Première fois (depuis `C:\Antivirus-Saint-Lambert`) :

```powershell
git init -b main
git add .
git commit -m "Saint-Lambert 1.2.0"
# Créez un dépôt PUBLIC vide sur github.com (ex. saint-lambert), puis :
git remote add origin https://github.com/VOTRE-COMPTE/saint-lambert.git
git push -u origin main
git tag v1.2.0
git push origin v1.2.0
```

Nouvelle version : modifiez le code, `git commit`, puis `git tag v1.2.1` et `git push origin main v1.2.1`.

**Pourquoi un dépôt public :** la vérification des mises à jour interroge GitHub sans mot de passe. Celles d'un dépôt privé seraient invisibles. Aucun secret n'est dans le code : votre clé MalwareBazaar reste dans `%APPDATA%`, jamais dans le dépôt. Les versions publiées par GitHub Actions connaissent automatiquement leur dépôt. Pour une version construite à la main, renseignez « Dépôt GitHub » dans Réglages → À propos.

### Construire l'installateur `.exe` sur votre PC

Sur un PC Windows avec Python et [Inno Setup 6.3+](https://jrsoftware.org/isinfo.php) (`winget install JRSoftware.InnoSetup`) :

```powershell
cd SaintLambert
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Le résultat : `dist\SaintLambert-Setup-1.4.0.exe`. L'installateur contient deux exécutables, `SaintLambert.exe` (graphique) et `saintlambert-cli.exe` (console), ainsi que le script Defender épuré. Il s'installe dans `C:\Program Files\Saint-Lambert`, un dossier protégé : un logiciel malveillant sans droits administrateur ne peut pas le modifier.

**À savoir :** un `.exe` non signé déclenche l'avertissement SmartScreen « Windows a protégé votre ordinateur » (cliquez sur *Informations complémentaires → Exécuter quand même*). Il arrive aussi qu'un antivirus se méfie d'un exécutable PyInstaller neuf. Pour une diffusion plus large, il faudra un certificat de signature de code.

### Fichiers produits

`%APPDATA%\SaintLambert\` : `config.json` (réglages), `saint-lambert.log` (journal), `rapports.jsonl` (historique), `cache_malwarebazaar.sqlite`, `rules\` (vos règles YARA), `rules_community\` (YARA-Forge), `quarantine\`, `alerts\` (alertes en attente), `startup_baseline.json` (référence du démarrage).

### Test rapide

Le fichier de test EICAR (inoffensif) doit être bloqué par Defender dès sa création. Pour tester l'heuristique, copiez `notepad.exe` sous le nom `test.pdf` dans Téléchargements : le bouclier passe au rouge, et l'alerte apparaît dans l'historique.
