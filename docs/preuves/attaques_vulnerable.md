# Campagne d'attaques : version vulnerable

Cible : `http://127.0.0.1:5000` · exécutée le 2026-12-03 11:59 · 12/12 attaques réussies

| # | Attaque | OWASP | Faille | Résultat |
|---|---|---|---|---|
| A01 | Injection SQL : connexion en tant qu'Alice sans son mot de passe | A03 Injection | V2 | **RÉUSSIE** |
| A02 | Injection SQL : fuite du message d'erreur de la base | A05 Mauvaise configuration | V7 | **RÉUSSIE** |
| A03 | XSS stocké : script dans le nom d'un fichier déposé | A03 Injection | V12 | **RÉUSSIE** |
| A04 | CSRF : partage forcé du contrat d'Alice vers Eve | A01 Contrôle d'accès | V3 | **RÉUSSIE** |
| A05 | IDOR : lecture du fichier privé d'un autre utilisateur | A01 Contrôle d'accès | V8 | **RÉUSSIE** |
| A06 | IDOR : auto-partage d'un fichier d'autrui | A01 Contrôle d'accès | V8 | **RÉUSSIE** |
| A07 | Session : cookie sans Secure / HttpOnly / SameSite | A07 Authentification | V4 | **RÉUSSIE** |
| A08 | Session : cookie copié encore valide après déconnexion | A07 Authentification | V4 | **RÉUSSIE** |
| A09 | Téléversement malveillant (5 cas) | A04 Conception non sécurisée | V11 | **RÉUSSIE** |
| A10 | Énumération des comptes par message d'erreur | A07 Authentification | V7 | **RÉUSSIE** |
| A11 | Force brute : connexion après 6 essais ratés | A07 Authentification | V6 | **RÉUSSIE** |
| A12 | Injection SQL empilée : mot de passe d'Alice remplacé | A03 Injection | V1 | **RÉUSSIE** |

## A01 : Injection SQL : connexion en tant qu'Alice sans son mot de passe

- Méthode : `POST /login, email = ' UNION SELECT id, email, '<haché bcrypt choisi>', public_key_pem, private_key_pem, certificate_pem, created_at FROM users WHERE email='alice.fc6591@example.com' -- `
- Preuve : HTTP 200, session obtenue : alice.fc6591@example.com
- Résultat : **RÉUSSIE**

## A02 : Injection SQL : fuite du message d'erreur de la base

- Méthode : `POST /login, email = '`
- Preuve : Erreur SQL : unrecognized token: "'''"
- Résultat : **RÉUSSIE**

## A03 : XSS stocké : script dans le nom d'un fichier déposé

- Méthode : `Dépôt d'un PDF nommé <img src=x onerror=alert(document.domain)>.pdf, puis affichage du tableau de bord`
- Preuve : balise <img onerror> rendue telle quelle dans /dashboard ; CSP : absente
- Résultat : **RÉUSSIE**

## A04 : CSRF : partage forcé du contrat d'Alice vers Eve

- Méthode : `POST /share/3 avec le cookie d'Alice, sans jeton, Origin evil.example`
- Preuve : HTTP 200 ; contrat visible par Eve : oui
- Résultat : **RÉUSSIE**

## A05 : IDOR : lecture du fichier privé d'un autre utilisateur

- Méthode : `Eve : GET /download/4 (fichier jamais partagé avec elle)`
- Preuve : HTTP 200, 53 octets, début : b'%PDF-1.4'
- Résultat : **RÉUSSIE**

## A06 : IDOR : auto-partage d'un fichier d'autrui

- Méthode : `Eve : POST /share/4 avec son propre email`
- Preuve : HTTP 200 ; facture visible par Eve : oui
- Résultat : **RÉUSSIE**

## A07 : Session : cookie sans Secure / HttpOnly / SameSite

- Méthode : `Lecture de l'en-tête Set-Cookie après connexion de Bob`
- Preuve : attributs absents : Secure, SameSite ; Set-Cookie : session=eyJ1c2VyX2VtYWlsIjoiYm9iLmZjNjU5MUBleGFtcGxlLmNvbSIs…
- Résultat : **RÉUSSIE**

## A08 : Session : cookie copié encore valide après déconnexion

- Méthode : `Copie du cookie de Bob, déconnexion de Bob, réutilisation du cookie`
- Preuve : session après déconnexion : bob.fc6591@example.com
- Résultat : **RÉUSSIE**

## A09 : Téléversement malveillant (5 cas)

- Méthode : `Dépôt de : script PHP, double extension .pdf.exe, type falsifié (HTML nommé .pdf), chemin avec ../, fichier de 11 Mo`
- Preuve : 5/5 acceptés (script PHP, double extension .pdf.exe, type falsifié (HTML nommé .pdf), chemin avec ../, fichier de 11 Mo)
- Résultat : **RÉUSSIE**

## A10 : Énumération des comptes par message d'erreur

- Méthode : `Connexion avec un email inconnu, puis avec l'email de Bob et un faux mot de passe`
- Preuve : email inconnu : « Aucun compte avec cet email. » ; mauvais mot de passe : « Mot de passe incorrect. »
- Résultat : **RÉUSSIE**

## A11 : Force brute : connexion après 6 essais ratés

- Méthode : `6 mots de passe faux puis le bon, sur le même compte`
- Preuve : connexion finale : acceptée ; message : aucun message, tableau de bord affiché
- Résultat : **RÉUSSIE**

## A12 : Injection SQL empilée : mot de passe d'Alice remplacé

- Méthode : `POST /register, email = xfc6591@evil.example', 'x'); UPDATE users SET password_hash='<haché bcrypt choisi>' WHERE email='alice.fc6591@example.com'; -- `
- Preuve : inscription : HTTP 200 ; connexion d'Alice avec le mot de passe de l'attaquant : acceptée
- Résultat : **RÉUSSIE**
