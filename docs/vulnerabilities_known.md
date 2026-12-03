# Failles de la version vulnérable et correctifs de la version sécurisée

Les 15 failles volontaires de la branche `vulnerable` (Livrable 2) et leur correctif dans la branche `secure` (Livrable 3). Chaque correctif est validé par une attaque rejouée (`attacks/`) et par un test (`tests/test_secure_app.py`). Le détail est dans `docs/Rapport_audit.pdf` (fiches F-01 à F-09).

| # | Faille (version vulnérable) | Catégorie OWASP | Correctif (version sécurisée) | Fiche | Validation |
|---|---|---|---|---|---|
| V1 | Requête SQL par concaténation à l'inscription (requêtes empilées) | A03 Injection | Requêtes paramétrées, email validé | F-01 | A12 |
| V2 | Requête SQL par concaténation à la connexion | A03 Injection | Requêtes paramétrées | F-01 | A01 |
| V3 | Aucun jeton CSRF | A01 Contrôle d'accès | Jeton par session vérifié sur chaque POST, contrôle de l'Origin, SameSite=Lax | F-03 | A04 |
| V4 | Cookie sans Secure ni SameSite, session côté client sans expiration ni invalidation | A07 Authentification | Sessions côté serveur, régénération, expiration 30 min, cookie durci, HTTPS local | F-05 | A07, A08 |
| V5 | `secret_key` dans le code source | A05 Configuration | Lue depuis l'environnement ou `instance/` | F-05 | revue de code |
| V6 | Pas de limitation des tentatives de connexion | A07 Authentification | Verrouillage 15 min après 5 échecs, plafond par IP | F-06 | A11 |
| V7 | Messages d'erreur détaillés (compte inexistant, erreur SQL) | A07 / A05 | Message générique, pages d'erreur génériques | F-06, F-09 | A02, A10 |
| V8 | IDOR sur `/download`, `/verify`, `/share` | A01 Contrôle d'accès | Propriétaire ou partage actif vérifié à chaque requête, 403, UUID | F-04 | A05, A06 |
| V9 | Clé AES des fichiers en clair en base | A02 Cryptographie | Clé enveloppée par la clé maître ; copie ECDH par destinataire | F-08 | A13 |
| V10 | Clé privée des utilisateurs en clair en base | A02 Cryptographie | Chiffrée par PBKDF2 + AES-GCM, déchiffrée en mémoire | F-08 | A13 |
| V11 | Aucun contrôle des fichiers déposés | A04 Conception | Liste blanche, signature du format, 10 Mo, nom validé | F-07 | A09 |
| V12 | Nom de fichier affiché sans échappement (XSS stocké) | A03 Injection | Échappement Jinja2, Content-Security-Policy | F-02 | A03 |
| V13 | Clé privée de l'AC non chiffrée | A02 Cryptographie | Chiffrée par `CA_PASSPHRASE` | F-08 | revue de code |
| V14 | Serveur en mode debug | A05 Configuration | `debug=False`, en-têtes de sécurité | F-09 | ZAP |
| V15 | Pas de politique de mots de passe | A07 Authentification | 12 à 64 caractères, 4 classes | F-06 | test |
