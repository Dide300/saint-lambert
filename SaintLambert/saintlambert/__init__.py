"""Saint-Lambert — compagnon léger de Microsoft Defender.

Analyse à la demande (moteur Defender), vérification d'empreintes auprès de
MalwareBazaar (abuse.ch), règles YARA et surveillance du dossier Téléchargements.
Aucun fichier n'est envoyé en ligne : seule l'empreinte SHA-256 est interrogée.
"""
__version__ = "1.4.0"
APP_NAME = "Saint-Lambert"
