# Cyber Mouse

**Vos serveurs SSH, une seule fenêtre : fichiers, terminal et outils serveur côte à côte.**

Cyber Mouse est un fork de [Cyberdog](https://github.com/pickywawa/cyberdog) par pickywawa, sous licence MIT. Il est maintenu par ZeroOrbitLabs. Muse et Claude sont cités dans les contributeurs du [README principal](README.md).

## État actuel (2.5.21)

- **macOS universal uniquement** : un seul DMG/ZIP pour Apple Silicon et Intel. Aucune version Windows, Linux ou par architecture. L'application est signée avec une identité auto-signée stable (`Cyber Mouse Signing`), pas un certificat Apple Developer ID, et elle n'est pas notarisée.
- **Protocoles** : SSH/SFTP uniquement, dans le même explorateur. FTP/FTPS, WebDAV et SMB ont été supprimés en 2.5.18, les stockages cloud S3, Azure, Dropbox, OneDrive et Google Drive en 2.5.17 ; un serveur enregistré de ces types reste dans la liste mais ne se connecte plus et sa modification échoue également avec une erreur claire. La sauvegarde chiffrée age (Réglages → Général) reste le moyen de déplacer la configuration vers un autre Mac ; l'import/export ZIP a été supprimé.
- **SSH post-quantique** : l'échange de clés préfère `mlkem768x25519-sha256` ; un mode strict facultatif (Réglages, désactivé par défaut) ne propose que cet algorithme et échoue clairement si le serveur ne le prend pas en charge.
- **Phrases de passe mémorisées** : stockées définitivement, chiffrées sur ce Mac (identité locale en mode 600, pas le trousseau de connexion) ; elles survivent à la fermeture, à la déconnexion, au redémarrage et aux mises à jour. Seule l'action explicite « Oublier » les supprime.
- **Local uniquement** : aucun compte, aucune connexion/inscription, aucune équipe, aucun coffre de secrets, aucune télémétrie et aucun module de mise à jour intégré. Pour mettre à jour, téléchargez la nouvelle version.
- **Fonctions supprimées** : compte cloud et équipes, coffres de secrets, mise à jour intégrée, panneau Transferts et copie vers un serveur, actions rapides, éditeur de code intégré, bastions (rebonds SSH), pages Behavior/Options/Need help de l'éditeur de serveur, import/export de configuration (ZIP), import de serveurs depuis d'autres clients, import de la configuration SSH de VS Code, et les stockages cloud ci-dessus. L'édition de fichiers se fait avec *Edit with…*, qui renvoie le fichier à chaque enregistrement. Les téléchargements/envois de l'explorateur et la synchronisation de dossiers restent.
- **Journaux du terminal** : conservés au maximum 30 jours, 200 fichiers et 100 Mio au total ; les plus anciens sont supprimés automatiquement, jamais celui en cours d'écriture.

## Installation

Téléchargez le DMG universal depuis la [page des releases](https://github.com/ZeroOrbitLabs/cyber-mouse/releases), ouvrez-le et glissez **Cyber Mouse** dans **Applications**. Au premier lancement, macOS peut bloquer l'application : Réglages Système → Confidentialité et sécurité → **Ouvrir quand même** (sur les anciens macOS : clic droit → Ouvrir).

La documentation complète et à jour est dans le [README principal (en anglais)](README.md) ; l'historique des versions est dans [CHANGELOG.md](CHANGELOG.md).

## Licence

MIT, voir [LICENSE](LICENSE).
