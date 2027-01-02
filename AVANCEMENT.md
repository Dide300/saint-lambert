# Saint-Lambert — fichier d'avancement

Projet de Serge (Liège) : Microsoft Defender réglé au maximum, plus **Saint-Lambert**, un compagnon léger dans la barre des tâches.
Dépôt : https://github.com/Dide300/saint-lambert (public) · Sources sur le PC : `C:\Antivirus-Saint-Lambert`

---

## État actuel (01/01/2027)

| Élément | État |
|---|---|
| AVG | Désinstallé. Defender est l'antivirus principal (mode Normal) |
| Defender épuré | Appliqué le 07/12 : temps réel, cloud « High », PUA, protection réseau **activée**, 16 règles ASR, anti-ransomware **Activé**, protection contre les falsifications activée |
| Saint-Lambert | **2.0.0** publiée le 01/01/2027 (sauvegarde chiffrée). **2.0.1** prête à publier (alertes ASR : bon programme affiché, composants de Windows sans notification) |
| Anti-intrusion | ✅ Journal de Defender lisible depuis le compte standard (repère posé à l'événement 4289). Bilan : **14/15** (01/01/2027, 19:31) : Assistance à distance désactivée ; reste seulement les logiciels à mettre à jour (reporté) |
| Pilotes | ✅ À jour le 02/01/2027 : BIOS ASUS FX706LI 310 (dernière version), NVIDIA GTX 1650 Ti 32.0.16.1062 (juin 2026), **Intel UHD Graphics 31.0.101.2146** (novembre 2026). Le 02/01 à 08:29, Windows Update avait remis l'ancien pilote ASUS 26.20.100.7985 (mars 2020), repéré par le point « Pilotes et BIOS » du bilan. Réglage appliqué : **Windows Update n'installe plus de pilotes** (`HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate` → `ExcludeWUDriversInQualityUpdate = 1` ; remettre à 0 pour annuler). Pilote Intel réinstallé depuis intel.com (page « 7th-10th Gen Processor Graphics », Intel DSA désinstallé). Pilotes désormais à mettre à jour soi-même : application NVIDIA, site Intel ; le bilan prévient au-delà de 2 ans |
| Rapport hebdomadaire | ✅ Premier rapport généré le 01/01/2027 : 11/12, 0 alerte, 6 fichiers sains, 11 programmes appris par la surveillance réseau, 8 logiciels à mettre à jour (Paint.NET déjà fait) |
| Réseau | ✅ Validé sur le PC : 15 connexions lues (IPv4 et IPv6), **4 509 serveurs malveillants** dans les listes (ThreatFox 4 508, Feodo 1). URLhaus répond avec la clé abuse.ch. Le DNS chiffré vers DNS4EU (86.54.11.1:443) est bien visible |
| Logiciels (winget) | Lecture validée sur le PC : les 10 mises à jour affichées par `winget upgrade` sont toutes reconnues (01/01/2027) |
| Bilan de sécurité | ✅ **11 sur 11** points au vert (01/01/2027) : Defender, mises à jour, pare-feu, UAC, compte standard, intégrité de la mémoire, LSA, Secure Boot, chiffrement du disque, SmartScreen, DNS4EU |
| DNS4EU | ✅ Actif sur le PC (Wi-Fi et Ethernet) ; DNS d'origine sauvegardés |
| MalwareBazaar | Clé abuse.ch enregistrée et fonctionnelle |
| Règles YARA | ✅ 8 règles maison + **5 064 règles YARA-Forge** (version 20261227, 27 incompatibles écartées), stockées brouillées. Aucune nouvelle détection Defender (toujours 12, toutes anciennes) |
| Mises à jour automatiques | Actives : dépôt `Dide300/saint-lambert`, vérification quotidienne |
| Webcam | ✅ **Désactivée** le 28/12 (Réglages → Caméra et micro). Jamais utilisée depuis la réinstallation de Windows. Saint-Lambert surveille quand même toute tentative de la rallumer |

---

## Historique des versions

### 2.0.1 — 01/01/2027
- **Alertes « règle ASR » corrigées** (signalé par Serge : deux alertes « action suspecte de lsass.exe » à 22:15 et 22:46) :
  - C'était le service Windows **SysMain** (`svchost.exe -s SysMain`) qui touchait la mémoire de LSASS : fausse alerte connue de la règle « Vol de mots de passe (LSASS) », que Defender a bloquée sans gêner Windows.
  - Windows en français écrit `Chemin d’accès` avec une apostrophe typographique : Saint-Lambert ne lisait pas ce champ. Corrigé, y compris pour les blocages de l'anti-rançongiciel.
  - Pour la règle LSASS, Defender inverse les rôles (« Nom du processus » = lsass.exe, la cible ; « Chemin d'accès » = le programme fautif). Saint-Lambert affiche désormais le bon programme, avec le nom du service pour `svchost.exe`, et le nom de la règle ASR pour les autres règles.
  - Un composant de Windows (`C:\Windows\…`) bloqué par une règle ASR est noté dans l'historique et le rapport, **sans notification**. Un programme hors de Windows déclenche toujours une notification.
- 59 tests automatiques, dont le message réel de Windows en français.

### 2.0.0 — 01/01/2027
- **Sauvegarde intégrée** (nouvelle page « Sauvegarde », juste après le bilan) :
  - Copie de vos dossiers sur un disque USB externe, dans un dossier `SaintLambert-Sauvegarde` (le reste du disque n'est pas touché). Par défaut : Documents, Images et Bureau, à leur emplacement réel. D'autres dossiers s'ajoutent en un clic, et des exclusions sont prévues (`node_modules`, `.venv`, `__pycache__`, fichiers temporaires…).
  - **Chiffrement AES-256-GCM** de tout : contenu, noms des fichiers, liste des dossiers. Un disque perdu ou volé ne révèle rien, pas même les noms. Chaque bloc de 4 Mo est authentifié : un fichier abîmé, tronqué ou modifié est détecté.
  - **Mot de passe** (10 caractères minimum, une phrase est idéale) : il protège une clé aléatoire de 256 bits (scrypt). Sur ce PC, la clé est aussi gardée protégée par Windows (DPAPI) : les sauvegardes automatiques n'ont pas besoin du mot de passe. Pour restaurer sur un autre PC, le mot de passe suffit.
  - **Versions** : un instantané par sauvegarde. Un fichier inchangé n'est pas recopié (dédoublonnage par contenu) : seule la première sauvegarde est longue. On garde une version par jour pendant 14 jours, une par semaine pendant 8 semaines et une par mois pendant 12 mois ; les fichiers que plus aucune version n'utilise sont effacés. Aucun fichier n'est jamais effacé si une seule version est illisible.
  - **Automatique** : dès que le disque est branché, si la dernière sauvegarde a plus de 20 heures, puis une notification « Vous pouvez débrancher le disque ». Le disque de sauvegarde n'est pas analysé comme une clé USB. Un rappel est envoyé si aucune sauvegarde n'a été faite depuis 7 jours (réglable).
  - **Restaurer** : parcourir une version (arborescence et recherche), restaurer la sélection ou tout, dans un dossier « Restauration du … ». Vos fichiers actuels ne sont jamais écrasés. Chaque fichier restauré est contrôlé par son empreinte.
  - **Vérifier** : relit et déchiffre toute la dernière version.
  - Une seule sauvegarde à la fois (barre des tâches ou fenêtre).
  - Menu de la barre des tâches : « Sauvegarder maintenant ».
  - Rapport hebdomadaire : section « Sauvegarde », et conseil si aucune sauvegarde n'existe ou si la dernière a plus de 7 jours.
  - Ligne de commande : `saintlambert backup etat | lancer | versions | verifier | restaurer --version … --vers DOSSIER [chemins]`.
  - Nouvelle dépendance : `cryptography` (bibliothèque de référence pour Python).
- Essais : 200 Mo et 2 000 fichiers en 4 s la première fois, 0,06 s la fois suivante (rien de changé).
- 58 tests automatiques, dont 7 pour la sauvegarde : aller-retour complet, rien de lisible sur le disque, fichier modifié ou tronqué détecté, rétention, nettoyage, mot de passe, clé locale (DPAPI sur Windows), dossiers Windows, tâche complète et rapport.

### 1.9.4 — 01/01/2027
- **Entretien : la fenêtre de réglages est découpée en un fichier par page.** Rien ne change à l'écran.
  - Avant : un seul fichier `settings_window.py` de près de 2 000 lignes pour les 13 pages.
  - Maintenant : un dossier `saintlambert/reglages/` :
    - `fenetre.py` : la fenêtre, le menu de gauche, la barre du bas, les tâches de fond et les outils communs à plusieurs pages ;
    - `commun.py` : les constantes partagées ;
    - `pages/` : un fichier par page (`bilan.py`, `saint_lambert.py`, `defender.py`, `asr.py`, `exclusions.py`, `demarrage.py`, `camera_micro.py`, `navigation.py`, `reseau.py`, `logiciels.py`, `quarantaine.py`, `historique.py`, `a_propos.py`), de 40 à 270 lignes chacun.
  - Les composants communs (cartes, interrupteurs, boutons) restent dans `widgets.py`, comme avant.
  - Vérifié : les 13 pages sont identiques au pixel près avant et après (captures comparées), les 112 fonctions de la fenêtre sont toutes présentes et aucune n'est définie deux fois.
- Nouveau test : chaque page du menu existe bien dans la fenêtre assemblée.
- 52 tests automatiques.

### 1.9.3 — 01/01/2027
- **Bilan de sécurité : 16 points**, avec un nouveau point « Pilotes et BIOS » :
  - pilotes proposés par Windows Update et pas encore installés (lecture de la dernière recherche faite par Windows, sans aller sur Internet) ;
  - pilote graphique de plus de 2 ans (Intel, NVIDIA, AMD ; les cartes virtuelles sont ignorées) ;
  - BIOS de plus de 3 ans.
  - Saint-Lambert ne peut pas connaître la dernière version de chaque fabricant : il se fie à l'âge, et affiche un conseil (orange), jamais une alerte.
  - Un bouton ouvre l'outil du fabricant (application NVIDIA, Intel Driver & Support Assistant, AMD Software, MyASUS, Lenovo, HP, Dell…).
  - Un bouton « C'est la dernière version » retient la version : elle n'est plus signalée tant qu'elle ne change pas (utile quand le fabricant ne publie plus de BIOS, comme pour l'ASUS FX706LI et son BIOS 310).
- Un point du bilan peut maintenant avoir deux boutons.
- 51 tests automatiques.

### 1.9.2 — 01/01/2027
- **Nettoyage après les mises à jour** (question de Serge : « sommes-nous certains de la suppression des résidus ? ». Réponse : non, pas complètement) :
  - L'installateur téléchargé à chaque mise à jour restait dans le dossier temporaire de Windows (`%TEMP%\SaintLambert-Setup-x.y.z.exe`), un de plus à chaque version. Saint-Lambert supprime désormais les anciens installateurs (et les fichiers de résultat administrateur restés après un plantage), au démarrage puis toutes les heures.
  - Dans `C:\Program Files\Saint-Lambert`, les fichiers d'une ancienne version devenus inutiles pouvaient rester. L'installateur efface maintenant l'ancien dossier des bibliothèques (`_internal`) avant de copier la nouvelle version.
  - À la désinstallation, le dossier de Program Files est entièrement supprimé. Les réglages et l'historique restent dans `%APPDATA%\SaintLambert`, volontairement.
  - L'historique des analyses est limité aux 5 000 dernières, et les rapports hebdomadaires à un an.
- 50 tests automatiques.

### 1.9.1 — 01/01/2027
- **Logiciel bloqué par la protection anti-rançongiciel** (Autodesk Fusion, 01/01/2027) : Defender empêchait Fusion360.exe de modifier les dossiers protégés (Documents…). Ce n'est pas Saint-Lambert qui bloquait, mais la protection de Defender activée par le profil « Defender épuré » ; Saint-Lambert 1.9.0 affichait seulement une notification.
  - Désormais, une **alerte** s'ouvre avec **« Autoriser ce logiciel »** (une demande administrateur) ou « Laisser bloqué ». Les composants de Windows restent en simple notification.
  - Les logiciels qui changent de dossier à chaque mise à jour (Fusion : `…\webdeploy\production\<empreinte>\Fusion360.exe`, Discord `app-1.2.3`…) sont autorisés avec un `*` à la place du dossier variable, pour que l'autorisation survive aux mises à jour.
  - Le message de Defender est mieux lu (programme bloqué et fichier visé, en français et en anglais).
- 48 tests automatiques.

### 1.9.0 — 01/01/2027
- **Anti-intrusion** (nouvelle carte dans la page Saint-Lambert), contre les techniques les plus répandues en 2026 :
  - **Garde ClickFix** : le presse-papiers est surveillé. Dès qu'une page web y copie une commande dangereuse (télécharger et exécuter, commande encodée, mshta, regsvr32, commande déguisée en « vérification anti-robot »…), une alerte prévient **avant** qu'elle soit collée dans Exécuter (Win+R) ou le Terminal, avec « Vider le presse-papiers ». L'historique d'Exécuter est aussi vérifié, au cas où. Les commandes PowerShell ordinaires (git, winget…) ne déclenchent rien.
  - **Prise en main à distance** : alerte dès qu'AnyDesk, TeamViewer, Assistance rapide, RustDesk, ScreenConnect… démarre (une quarantaine d'outils), même s'il est signé. Boutons « Fermer » et « C'est moi, autoriser ».
  - **Attaques contre Defender** : le journal de Defender est lu chaque minute. Alerte si une **exclusion** est ajoutée (bouton « Retirer l'exclusion »), si une protection est coupée, si la protection contre les falsifications bloque une tentative, et à chaque **détection**. Les actions bloquées par les règles ASR et l'anti-rançongiciel vont dans le rapport. Les changements faits par Saint-Lambert lui-même sont reconnus.
- **Bilan de sécurité : 15 points** (au lieu de 12) :
  - « Accès à distance fermé » : Bureau à distance, Assistance à distance, serveur SSH, ports d'accès à distance ouverts (VNC, TeamViewer, AnyDesk…). Bouton « Fermer (administrateur) ».
  - « Verrouillage après mauvais mots de passe » : bouton « Activer » (10 essais).
  - « Connexion non détournée » : fichier hosts (sites importants redirigés, comme une banque ou Google), proxy imposé, proxy système.
  - Les deux premiers points, et celui-ci, sont surveillés toutes les 6 h comme les autres.
- Rapport hebdomadaire : nouvelles alertes (ClickFix, prise en main à distance, Defender) et nombre d'actions bloquées par Defender.
- Ligne de commande : `saintlambert-cli intrusion` vérifie que les trois gardes fonctionnent.
- **Publication en deux temps** : les tests tournaient déjà à chaque envoi sur GitHub, mais le tag partait en même temps. Désormais, on envoie d'abord, on attend que les tests passent, puis on crée le tag (voir « Informations utiles »).
- 47 tests automatiques.

### 1.8.1 — 01/01/2027
- **Fausse alerte réseau corrigée** : Chrome était signalé comme « contactant un serveur malveillant connu » (216.198.79.1, source ThreatFox). Cette adresse appartient à **Vercel**, un hébergeur qui sert des milliers de sites sur la même adresse : il suffit qu'un seul site malveillant y soit hébergé pour qu'elle figure dans les listes. Les adresses partagées des grands hébergeurs (Vercel, Cloudflare, Fastly, GitHub Pages, Netlify) sont désormais ignorées. Le filtrage par nom de site reste assuré par DNS4EU et URLhaus.
- Alerte « serveur malveillant » : nouveau bouton **« Ignorer cette adresse »**. La signature du programme est reprise de ce qui est déjà connu (Chrome apparaissait « non signé »).
- Démarrage : les fins d'installation après redémarrage des installateurs WiX/Burn (`C:\ProgramData\Package Cache\{…}\… /burn.runonce`, utilisés par .NET, le pilote Intel…) ne sont plus signalées, seulement si elles sont écrites avec les droits administrateur.
- Rapport : le point « Logiciels à jour » reprend la liste la plus récente. Réseau : Saint-Lambert ne se compte plus lui-même comme programme inconnu ; les composants de Windows ont l'éditeur « Windows ».
- 41 tests automatiques.

### 1.8.0 — 01/01/2027
- **Rapport hebdomadaire** : chaque lundi à 9 h (ou au premier démarrage qui suit si le PC était éteint), une page HTML résume la semaine et s'ouvre dans le navigateur.
  - Contenu : bandeau (semaine calme ou agitée), chiffres clés, **« À faire »**, bilan de sécurité (et son point le plus bas de la semaine), alertes, fichiers analysés, clés USB, nouveaux programmes connectés, logiciels mis à jour et à mettre à jour.
  - Imprimable. Les données restent sur le PC (`%APPDATA%\SaintLambert\rapports-hebdo\`).
  - « Générer maintenant » (page Saint-Lambert), menu de l'icône « Rapport de la semaine », et `saintlambert-cli report`.
  - Nouveau journal des événements (alertes, bilans, clés USB, mises à jour, blocages), conservé 180 jours : les alertes traitées ne disparaissent plus de l'historique.
- **Clé abuse.ch** : la carte explique à quoi sert la clé (MalwareBazaar, URLhaus, ThreatFox) et comment l'obtenir en 3 étapes, avec un bouton **« Obtenir une clé gratuite »** qui ouvre auth.abuse.ch. Si la clé manque, les pages Réseau et Navigation le signalent et renvoient vers ce bouton.
- Réseau : adresses IPv6 entre crochets ; les services de Windows apparaissent par leur nom (« svchost.exe (système) »).
- 37 tests automatiques. Construction GitHub réussie du premier coup.
- Corrigé en 1.8.1 : dans le rapport, le point « Logiciels à jour » du bilan reprend la liste la plus récente (le rapport annonçait 9 logiciels dans le bilan et 8 dans la liste) ; Saint-Lambert lui-même n'est plus compté comme programme inconnu par la surveillance réseau ; les composants de Windows y apparaissent avec l'éditeur « Windows ».

### 1.7.0 — 01/01/2027
- **Réseau** (nouvelle page) : les programmes qui se connectent à Internet, lus directement dans Windows toutes les 10 s, sans droits administrateur.
  - **Apprentissage** pendant 24 h : les programmes habituels sont notés sans alerte. Ensuite, un **nouveau programme non signé** qui se connecte déclenche une alerte (option : tout nouveau programme). Les composants de Windows ne sont jamais signalés.
  - **Serveurs malveillants connus** : les connexions sont comparées, sur le PC, aux listes **ThreatFox** (serveurs de contrôle des 7 derniers jours, avec la clé abuse.ch) et **Feodo Tracker**, mises à jour toutes les 6 h. Une alerte est levée même pendant l'apprentissage.
  - L'alerte propose « Bloquer l'accès Internet » (règle du pare-feu Windows, une demande administrateur), « Autoriser » et « Fermer le programme ». La page Réseau permet de bloquer, débloquer ou oublier un programme, et d'afficher les connexions actuelles.
- **Vérifier un lien** (page Navigation, et menu de l'icône) : le lien est comparé à **URLhaus** (abuse.ch). Si le lien exact est inconnu, le site est aussi vérifié, avec une mise en garde pour les grandes plateformes (GitHub, Discord…) qui hébergent aussi des liens piégés.
- **Téléchargements** : le lien d'origine de chaque fichier (Mark-of-the-Web) est vérifié auprès d'URLhaus. Seul le lien exact compte, pour éviter les fausses alertes sur les grandes plateformes.
- Changement chez abuse.ch (octobre 2026) : les exports de données demandent maintenant la clé Auth-Key. URLhaus et ThreatFox utilisent donc la clé déjà enregistrée pour MalwareBazaar.
- Ligne de commande : `saintlambert-cli network` (`--refresh` pour télécharger les listes) et `saintlambert-cli link <adresse>`.
- 34 tests automatiques.
- Première construction refusée : le test réseau vérifiait la vraie signature de programmes imaginaires (introuvables sous Windows). Signature simulée dans le test, tag déplacé, construction réussie.
- Corrigé en 1.8.0 : adresses IPv6 affichées entre crochets (`[2607:6bc0::10]:443`) ; les services de Windows apparaissent par leur nom (« svchost.exe (système) ») au lieu de « processus 2592 ».

### 1.6.0 — 01/01/2027
- **Logiciels** (nouvelle page) : les mises à jour disponibles d'après **winget**, le gestionnaire de paquets de Windows. « Tout mettre à jour », « Mettre à jour la sélection » (installation silencieuse), « Ignorer ce logiciel ». Vérification automatique chaque jour, avec une notification quand de nouvelles mises à jour apparaissent.
  - winget tourne avec les droits de l'utilisateur. Si un installateur demande les droits administrateur, Windows affiche lui-même la demande. Ne pas lancer winget depuis le compte administrateur : les logiciels « par utilisateur » iraient dans le mauvais profil.
  - Le bilan de sécurité gagne un **12e point** : « Logiciels à jour ».
- **Clés USB et disques externes** : analyse automatique dès le branchement. Saint-Lambert recherche les pièges des virus USB (autorun.inf, raccourcis qui lancent cmd, PowerShell ou rundll32, dossiers cachés), vérifie les programmes et scripts comme les téléchargements (MalwareBazaar, YARA, heuristiques), puis lance une analyse Defender de toute la clé (option). Notification « rien à signaler » ou alertes avec quarantaine. Rien n'est lancé depuis la clé.
- Ligne de commande : `saintlambert-cli software` (et `--raw` pour la sortie brute de winget).
- Correction : Windows 11 apparaissait comme « Windows 10 » dans le bilan (le registre de Windows n'a jamais été mis à jour par Microsoft).
- 29 tests automatiques.
- Première construction GitHub refusée : un test de clé USB supposait qu'un dossier « .nom » est caché, vrai sous Linux mais pas sous Windows (où c'est un attribut). Test corrigé, tag v1.6.0 déplacé, construction réussie.

### 1.5.0 — 01/01/2027
- **Bilan de sécurité** (nouvelle page, ouverte en premier dans les réglages) : 11 points de contrôle, lus **sans droits administrateur**, donc aussi depuis un compte standard.
  - Defender (temps réel, protection contre les falsifications, âge des signatures), mises à jour Windows (dernière installation, redémarrage en attente, pause), pare-feu (3 profils), contrôle des comptes (UAC), type de compte utilisé, intégrité de la mémoire, protection LSA, démarrage sécurisé, chiffrement du disque (BitLocker ou chiffrement de l'appareil sur Windows Famille), SmartScreen, DNS4EU.
  - Score « x sur y points au vert ». Chaque point à corriger a son bouton : page Windows concernée, mise à jour des signatures, ou correction directe (pare-feu, UAC) en une demande administrateur.
- **Surveillance** : la barre des tâches refait le bilan toutes les 6 heures. Si un point qui était correct se dégrade (pare-feu coupé, Defender désactivé, DNS4EU remplacé…), une alerte s'ouvre avec « Corriger », « Ouvrir le bilan » et « Ignorer ». L'alerte se ferme toute seule quand le point est corrigé.
- Ligne de commande : `saintlambert-cli posture` (et `--raw` pour les valeurs brutes).
- 25 tests automatiques.
- Confirmé sur le PC : 11 sur 11. Petit défaut d'affichage corrigé pour la version suivante : Windows 11 apparaissait comme « Windows 10 » (le registre de Windows n'a jamais été mis à jour par Microsoft).

### 1.4.0 — 28/12/2026
- **Navigation : DNS4EU** (nouvelle page). C'est le résolveur DNS financé par l'Union européenne : il refuse de donner l'adresse des sites malveillants et frauduleux. Trois choix : « Box », « DNS4EU », « DNS4EU + anti-pub ».
  - Appliqué au Wi-Fi et à l'Ethernet, en **IPv4 et IPv6** (sinon l'IPv6 de la box contournerait le filtre). Docker, WSL et les VPN ne sont pas touchés.
  - DNS chiffré (DoH) enregistré pour les adresses DNS4EU.
  - Configuration d'origine sauvegardée ; « Box » la rétablit (DNS automatiques, ou réglage manuel d'origine).
  - Après application, la connexion est testée ; si Internet ne répond plus, Saint-Lambert propose de revenir en arrière.
- **GitHub Actions passées à Node.js 24** : `checkout@v6`, `setup-python@v6`, `upload-artifact@v6`, `action-gh-release@v3`. Fin de l'avertissement « Node.js 20 is deprecated ».

### 1.3.4 — 28/12/2026
- **Bug de la 1.3.3** : le repérage du début des règles échouait quand une ligne vide les précède, ce qui est le cas dans le vrai paquet (`'NoneType' object has no attribute 'group'`). Corrigé, avec un test reprenant la mise en page réelle de YARA-Forge.
- **Validé sur le vrai paquet YARA-Forge du 27/12** (171 607 lignes, 5 091 règles), téléchargé dans l'environnement Linux isolé du PC. En simulant la version Windows de YARA, 26 règles sont écartées (vérification de certificats : Netwalker, Nefilim, Redline, outils RMM…) et **5 065 sont gardées**, en environ 11 s en arrière-plan.
- Leçon : tester sur le vrai paquet avant de publier, pas seulement sur un exemple simplifié.
- **Confirmé sur le PC (17:51)** : 5 064 règles installées, 27 écartées (une de plus que la simulation, à cause d'un autre champ de signature absent sous Windows). Fichier `yara-forge-core.slr` présent, Defender n'y touche plus.

### 1.3.3 — 28/12/2026
- **Règles YARA-Forge du 27/12 rejetées en bloc** : une fois Defender hors de cause, la vraie erreur est apparue (`invalid field name "number_of_signatures"`). Certaines règles vérifient les signatures numériques des programmes, une fonction absente de la version Windows de yara-python. Une seule règle incompatible faisait rejeter les ~5 090 règles.
- Désormais (fonctionne à partir de la 1.3.4), les règles incompatibles sont **écartées** (toutes celles qui utilisent le même champ, d'un coup), et les autres sont gardées. Le nombre de règles écartées est noté dans le journal.
- Vérifié : la 1.3.2 n'a déclenché **aucune** nouvelle détection Defender. La 12e détection (17:21) venait du dernier essai de la 1.3.1.

### 1.3.2 — 28/12/2026
- **Règles YARA-Forge supprimées par Defender (depuis le 19/12)** : un fichier de règles contient des extraits de vrais logiciels malveillants, et Defender le mettait en quarantaine. YARA était donc souvent indisponible (« Invalid argument »). Diagnostic **confirmé** par l'historique de Defender : 11 détections entre le 19/12 et le 28/12, aux mêmes heures que les erreurs du journal de Saint-Lambert. Désormais, les règles sont compilées **en mémoire** et stockées **brouillées** (`.slr`) : Defender n'y reconnaît plus rien, et aucune exclusion n'est nécessaire.
- **7 fausses alertes de démarrage (28/12)** : utilitaires ASUS (installés avec un pilote signé, dans `DriverStore`) et mises à jour d'Edge et de Chrome. Ils sont désormais reconnus, et les alertes se ferment toutes seules.
- **Cause de ces 7 alertes** : après la mise à jour automatique, Saint-Lambert redémarrait **en administrateur**. Il voyait alors des tâches planifiées invisibles en temps normal. Corrigé : l'installateur est lancé sans élévation forcée et relance Saint-Lambert avec les droits normaux.

### 1.3.1 — 28/12/2026
- **Installateur :** il ferme désormais Saint-Lambert tout seul (icône, réglages, alertes) avant la mise à jour. Avant, il fallait quitter le programme à la main, sinon les fichiers restaient verrouillés.
- Ajout de ce fichier d'avancement.

### 1.3.0 — 28/12/2026
- **Caméra et micro :** surveillance toutes les 3 s à partir du journal d'accès de Windows. Alerte si un programme non autorisé les allume, avec « Couper la caméra / Bloquer le micro », « Autoriser » et « Fermer le programme ».
- Nouvelle page de réglages « Caméra et micro » : état en direct, interrupteurs, historique, programmes autorisés.
- **Première publication sur GitHub :** la construction automatique (GitHub Actions) a réussi du premier coup (tests + installateur + Release).

### 1.2.1 — 15/12/2026 (installée le 18/12 par copie directe des fichiers)
- **Fausses alertes de démarrage corrigées :** les tâches Windows `\SoftLanding\` (astuces et centre de notifications) et les nettoyages d'Edge (`msedge_cleanup_…`) sont reconnus.
- Les identifiants `{GUID}` renouvelés par Windows ne sont plus pris pour de nouveaux programmes.
- Bouton « Tout autoriser » pour les alertes de démarrage ; les anciennes alertes devenues inutiles se ferment toutes seules.

### 1.2.0 — 15/12/2026
- **Quarantaine :** fichiers isolés et brouillés, restauration possible ; option de quarantaine automatique.
- **Centre d'alertes :** fenêtre en bas à droite avec boutons d'action.
- **Surveillance du démarrage :** clés Run, dossiers Démarrage, tâches planifiées, services, extensions Chrome/Edge/Brave/Firefox. Désactivation réversible.
- **Mises à jour :** règles YARA-Forge chaque semaine ; application via les Releases GitHub.
- Construction automatique avec GitHub Actions, 12 tests automatiques.

### 1.1.1 — 07/12/2026
- Nouvelle icône : bouclier rouge et jaune liégeois avec la **crosse d'évêque** de saint Lambert.

### 1.1.0 — 07/12/2026
- **Fenêtre de réglages** avec interrupteurs On/Off (fin des fichiers texte à modifier).
- Pilotage de Defender depuis l'interface : modifications groupées, **une seule demande administrateur**.
- Fenêtre d'analyse pour le menu « Envoyer vers ».
- **Installateur `.exe`** (PyInstaller + Inno Setup), installé dans `C:\Program Files\Saint-Lambert`.

### 1.0.0 — 30/11/2026 (d'abord nommé « Sentinelle », renommé Saint-Lambert le 01/12)
- Script **Defender épuré** (PowerShell), avec sauvegarde de l'état d'origine et mode Restore.
- Outil de barre des tâches : surveillance des Téléchargements, MalwareBazaar, YARA, analyse Defender.

### Correctifs du script Defender épuré — 07/12/2026
- Compatibilité avec Windows PowerShell 5.1 (`[ordered]`, variables en conflit, liste ASR vide).
- Nouveau mode anti-ransomware `Keep` (par défaut) : il conserve le réglage actuel.

---

## Informations utiles

- **Publier une nouvelle version** (après que Claude a mis les fichiers dans `C:\Antivirus-Saint-Lambert`), en deux temps depuis la 1.9.0 :
  ```powershell
  cd C:\Antivirus-Saint-Lambert
  git add . ; git commit -m "Saint-Lambert x.y.z" ; git push      # 1. envoi : GitHub lance les tests
  gh run watch                                                     #    attendre ✓ (sinon, corriger d'abord)
  git tag vx.y.z ; git push origin vx.y.z ; gh run watch          # 2. publication de la version
  ```
  Le PC propose la mise à jour dans le menu du bouclier sous 24 h, ou tout de suite via Réglages → À propos → « Vérifier maintenant ».
- **Mettre à jour à la main :** avant la 1.3.1, quitter Saint-Lambert (clic droit sur le bouclier → Quitter) avant de lancer l'installateur. Ce n'est plus nécessaire à partir de la 1.3.1.
- **Toujours vérifier la version** : la première ligne de `build.ps1` affiche la version construite. Plusieurs fois, un ancien zip a été pris par erreur.
- **PowerShell 5.1** abîme les guillemets imbriqués passés aux programmes externes : passer par une variable (`$u = gh api user | ConvertFrom-Json`).
- **Avertissement GitHub « Node.js 20 is deprecated »** : corrigé en 1.4.0.
- **Tester sous Windows, pas seulement sous Linux :** les tests tournent sur Windows dans GitHub Actions ; un test qui passe chez Claude (Linux) peut échouer là-bas.
- **winget depuis le bon compte :** lancer `saintlambert-cli software` dans un PowerShell normal (compte Asus), pas en administrateur, sinon winget regarde les logiciels du compte administrateur.
- **Compte standard :** les boutons « administrateur » de Saint-Lambert et ses mises à jour demandent le mot de passe du compte administrateur. Un changement de type de compte ne s'applique qu'après une nouvelle ouverture de session.
- **Les fichiers de règles YARA en clair sont pris pour des virus par Defender** : ne jamais les laisser en clair sur le disque (stockage brouillé depuis la 1.3.2).
- **Claude peut lire les alertes et le journal sur le PC** (lecture seule, `%APPDATA%\SaintLambert`), et copier les nouvelles versions dans `C:\Antivirus-Saint-Lambert`.

---

## Feuille de route

**Priorité 1 : les vrais trous**
- [ ] Sauvegarde automatique vers OVHcloud Object Storage (versions conservées et verrouillage des objets : résiste aux ransomwares)
- [x] Compte Windows standard au quotidien, administrateur réservé aux installations (31/12)
- [ ] Sécurité des comptes (mots de passe, double authentification) : suivi dans le document privé du projet

**Priorité 2 : à finir**
- [x] Publier sur GitHub (fait le 28/12)
- [x] Désactiver la webcam (fait le 28/12)
- [x] DNS4EU dans Saint-Lambert (1.4.0), activé sur le PC
- [ ] DNS4EU sur la box (protège aussi téléphones et tablettes)
- [x] Mettre à jour les actions GitHub (Node.js 24, 1.4.0)

**Priorité 3 : nouveaux modules Saint-Lambert**
- [x] Bilan de sécurité (1.5.0) : intégrité de la mémoire, LSA, BitLocker, Secure Boot, pare-feu, UAC, mises à jour Windows, SmartScreen, DNS4EU, avec alerte en cas de dégradation
- [x] Logiciels obsolètes (winget) avec mise à jour en un clic (1.6.0)
- [x] Surveillance réseau : programme inconnu qui se connecte à Internet, serveurs malveillants connus (1.7.0)
- [x] Analyse automatique des clés USB (1.6.0)
- [x] Vérification des liens (URLhaus) (1.7.0)
- [x] Rapport hebdomadaire (1.8.0)
- [—] Signature de l'exécutable : **abandonnée** (décision du 01/01/2027). Signer ne supprime plus l'avertissement SmartScreen tout de suite (la réputation doit s'accumuler, même avec un certificat EV). L'avertissement n'apparaît qu'à la **première installation** sur chaque PC : les mises à jour automatiques ne passent pas par SmartScreen. Option gratuite gardée en réserve : SignPath Foundation (projets open source).

**Priorité 4 : prochaines versions (proposées le 01/01/2027)**

*1.9.0 : petits ajouts, très rentables*
- [x] **Surveiller les attaques contre Defender** (1.9.0) : lire le journal de Defender (événements de changement de configuration) et alerter si une exclusion est ajoutée ou une protection coupée (premier geste de beaucoup de logiciels malveillants). Détections de Defender ajoutées aux alertes et au rapport hebdomadaire.
- [x] **Détournement de connexion** (1.9.0) : nouveau point du bilan « Connexion non détournée » (fichier `hosts`, proxy imposé, DNS modifié), avec alerte en cas de changement. Complète DNS4EU.
- [x] **Anti-intrusion (tendances 2026)** (1.9.0) :
  - **Garde ClickFix** : surveiller le presse-papiers et prévenir aussitôt si une page web y a copié une commande dangereuse (PowerShell encodé, `iex`/`irm`, `mshta`, `curl … | …`) avant qu'elle soit collée dans Exécuter (Win+R) ou le Terminal ; contrôle a posteriori de l'historique d'Exécuter (RunMRU).
  - **Outils de prise en main à distance** : alerte dès qu'AnyDesk, TeamViewer, Assistance rapide, ScreenConnect, RustDesk… démarre ou se connecte, même s'il est signé (arnaques au faux support bancaire ou technique), avec bouton « Couper ».
  - **Portes d'entrée** : nouveau point du bilan « Accès à distance fermé » (Bureau à distance, Assistance à distance, serveur SSH, ports ouverts à tout le réseau) et verrouillage du compte après plusieurs mauvais mots de passe.
  - Voleurs de mots de passe et de cookies (infostealers) : laissés à Defender et aux règles ASR (détection au niveau du noyau, hors de portée d'un outil léger).
- [x] **Tests GitHub à chaque envoi** (1.9.0 : ils existaient déjà ; la publication se fait maintenant en deux temps) (pas seulement à la publication d'une version) : les erreurs propres à Windows apparaissent avant de créer le tag.

*2.0 : la sauvegarde*
- [x] ~~**Sauvegarde intégrée** : chiffrée et versionnée, vers un disque USB externe (lancée automatiquement au branchement)~~ (fait en 2.0.0) ; OVHcloud plus tard. Nextcloud n'est pas une sauvegarde : un rançongiciel chiffrerait aussi la copie synchronisée.
- [ ] **Fichiers-pièges anti-rançongiciel** : faux documents cachés dans Documents ; s'ils sont modifiés, alerte et arrêt du programme responsable. Double la protection des dossiers de Defender.

*Entretien*
- [x] ~~Découper la fenêtre de réglages en un fichier par page~~ (fait en 1.9.4)
- [x] ~~Point « Pilotes » dans le bilan~~ (fait en 1.9.3) : pilotes en attente dans Windows Update, pilote graphique de plus de 2 ans, BIOS très ancien.

*Déconseillé* (contraire à l'esprit « sans artifices ») : moteur antivirus maison, VPN, « nettoyeur » ou « optimiseur ». Defender reste le moteur ; Saint-Lambert reste le compagnon léger qui surveille autour.

