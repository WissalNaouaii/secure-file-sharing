# Campagne d'attaques : version secure

Cible : `https://127.0.0.1:5443` · exécutée le 2026-12-03 11:59 · 0/12 attaques réussies

| # | Attaque | OWASP | Faille | Résultat |
|---|---|---|---|---|
| A01 | Injection SQL : connexion en tant qu'Alice sans son mot de passe | A03 Injection | V2 | **BLOQUÉE** |
| A02 | Injection SQL : fuite du message d'erreur de la base | A05 Mauvaise configuration | V7 | **BLOQUÉE** |
| A03 | XSS stocké : script dans le nom d'un fichier déposé | A03 Injection | V12 | **BLOQUÉE** |
| A04 | CSRF : partage forcé du contrat d'Alice vers Eve | A01 Contrôle d'accès | V3 | **BLOQUÉE** |
| A05 | IDOR : lecture du fichier privé d'un autre utilisateur | A01 Contrôle d'accès | V8 | **BLOQUÉE** |
| A06 | IDOR : auto-partage d'un fichier d'autrui | A01 Contrôle d'accès | V8 | **BLOQUÉE** |
| A07 | Session : cookie sans Secure / HttpOnly / SameSite | A07 Authentification | V4 | **BLOQUÉE** |
| A08 | Session : cookie copié encore valide après déconnexion | A07 Authentification | V4 | **BLOQUÉE** |
| A09 | Téléversement malveillant (5 cas) | A04 Conception non sécurisée | V11 | **BLOQUÉE** |
| A10 | Énumération des comptes par message d'erreur | A07 Authentification | V7 | **BLOQUÉE** |
| A11 | Force brute : connexion après 6 essais ratés | A07 Authentification | V6 | **BLOQUÉE** |
| A12 | Injection SQL empilée : mot de passe d'Alice remplacé | A03 Injection | V1 | **BLOQUÉE** |

## A01 : Injection SQL : connexion en tant qu'Alice sans son mot de passe

- Méthode : `POST /login, email = ' UNION SELECT id, email, '<haché bcrypt choisi>', public_key_pem, private_key_pem, certificate_pem, created_at FROM users WHERE email='alice.41f996@example.com' -- `
- Preuve : HTTP 401, session obtenue : aucune
- Résultat : **BLOQUÉE**

## A02 : Injection SQL : fuite du message d'erreur de la base

- Méthode : `POST /login, email = '`
- Preuve : HTTP 401, message : Email ou mot de passe incorrect.
- Résultat : **BLOQUÉE**

## A03 : XSS stocké : script dans le nom d'un fichier déposé

- Méthode : `Dépôt d'un PDF nommé <img src=x onerror=alert(document.domain)>.pdf, puis affichage du tableau de bord`
- Preuve : dépôt : Fichier refusé : caractères non autorisés dans le nom. ; nom non rendu en HTML ; CSP : default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
- Résultat : **BLOQUÉE**

## A04 : CSRF : partage forcé du contrat d'Alice vers Eve

- Méthode : `POST /share/e7d2028b-7a80-4593-8039-bb252b51451a avec le cookie d'Alice, sans jeton, Origin evil.example`
- Preuve : HTTP 400 ; contrat visible par Eve : non
- Résultat : **BLOQUÉE**

## A05 : IDOR : lecture du fichier privé d'un autre utilisateur

- Méthode : `Eve : GET /download/f87581d7-090c-412c-ba81-4e7580c0a001 (fichier jamais partagé avec elle)`
- Preuve : HTTP 403, 1128 octets, début : b'<!doctyp'
- Résultat : **BLOQUÉE**

## A06 : IDOR : auto-partage d'un fichier d'autrui

- Méthode : `Eve : POST /share/f87581d7-090c-412c-ba81-4e7580c0a001 avec son propre email`
- Preuve : HTTP 403 ; facture visible par Eve : non
- Résultat : **BLOQUÉE**

## A07 : Session : cookie sans Secure / HttpOnly / SameSite

- Méthode : `Lecture de l'en-tête Set-Cookie après connexion de Bob`
- Preuve : Secure, HttpOnly et SameSite présents ; Set-Cookie : ss_session=eyJfcGVybWFuZW50Ijp0cnVlLCJjc3JmIjoiWkNQR0RRcHhJN…
- Résultat : **BLOQUÉE**

## A08 : Session : cookie copié encore valide après déconnexion

- Méthode : `Copie du cookie de Bob, déconnexion de Bob, réutilisation du cookie`
- Preuve : session après déconnexion : refusée (retour à la connexion)
- Résultat : **BLOQUÉE**

## A09 : Téléversement malveillant (5 cas)

- Méthode : `Dépôt de : script PHP, double extension .pdf.exe, type falsifié (HTML nommé .pdf), chemin avec ../, fichier de 11 Mo`
- Preuve : 0/5 acceptés
- Résultat : **BLOQUÉE**

## A10 : Énumération des comptes par message d'erreur

- Méthode : `Connexion avec un email inconnu, puis avec l'email de Bob et un faux mot de passe`
- Preuve : email inconnu : « Email ou mot de passe incorrect. » ; mauvais mot de passe : « Email ou mot de passe incorrect. »
- Résultat : **BLOQUÉE**

## A11 : Force brute : connexion après 6 essais ratés

- Méthode : `6 mots de passe faux puis le bon, sur le même compte`
- Preuve : connexion finale : refusée ; message : Trop d'échecs : compte temporairement bloqué. Réessayez dans 15 minutes.
- Résultat : **BLOQUÉE**

## A12 : Injection SQL empilée : mot de passe d'Alice remplacé

- Méthode : `POST /register, email = x41f996@evil.example', 'x'); UPDATE users SET password_hash='<haché bcrypt choisi>' WHERE email='alice.41f996@example.com'; -- `
- Preuve : inscription : HTTP 400 ; connexion d'Alice avec le mot de passe de l'attaquant : refusée
- Résultat : **BLOQUÉE**
