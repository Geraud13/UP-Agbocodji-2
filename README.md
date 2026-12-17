# UP Agbocodji 2

## Enregistrement des mots de passe

Les connexions et changements de mot de passe utilisent les fonctions Vercel sous `api/auth/` et la base Neon. Dans les paramètres Vercel du projet, vérifiez que la variable d'environnement `DATABASE_URL` est définie pour les environnements déployés (Production et, si nécessaire, Preview). Redéployez après l'avoir ajoutée.

Au premier appel, l'application crée automatiquement la table `up_accounts` et y initialise les comptes avec leurs empreintes de mot de passe d'origine. Lors de la première connexion, l'empreinte historique est remplacée par une empreinte scrypt. Les nouveaux mots de passe ne sont jamais enregistrés en clair.

Les mots de passe qui avaient été changés avant cette mise à jour étaient stockés uniquement dans le navigateur : ils ne sont pas présents dans Neon. Après le déploiement, les comptes seront donc initialisés avec leurs mots de passe d'origine et chaque personne devra se connecter avec celui-ci puis définir un nouveau mot de passe.
