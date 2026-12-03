# Secure File Sharing : Projet Sécurité Informatique GLSI 3_4

Application Flask locale de partage sécurisé de fichiers (scénario Alice / Bob).

**Binôme :** Wissal Naouai (application et accès) et Ines Jridi (cryptographie, PKI, audit).
**Professeure :** Rabeb Ben Othmen

| Branche | Contenu |
|---|---|
| `vulnerable` | Livrable 2 : version volontairement vulnérable (HTTP, port 5000) |
| `secure` | Livrable 3 : version corrigée (HTTPS local, port 5443) + campagne d'attaques + rapport d'audit |

Rapport d'audit : `docs/Rapport_audit.pdf`. Liste des failles et correctifs : `docs/vulnerabilities_known.md`.

## Installation

```
python -m venv venv
venv\Scripts\Activate.ps1        (Linux / macOS : source venv/bin/activate)
pip install -r requirements.txt
```

## Lancement (version sécurisée)

```
python init_db.py      base vide, secrets locaux, AC locale, certificat HTTPS du serveur
python seed.py         Alice, Bob et un contrat partagé (données fictives)
python run.py          https://127.0.0.1:5443
```

Comptes de démonstration : `alice@example.com` / `Alice-Demo-2026!` et `bob@example.com` / `Bob-Demo-2026!`

Le navigateur affiche un avertissement, car notre AC locale n'est pas une autorité reconnue. Pour la démonstration, on peut soit continuer malgré l'avertissement, soit importer `pki/ca/ca.cert.pem` dans les autorités racines de confiance de Windows.

### Secrets

Aucun secret n'est dans le code ni dans Git. Ils sont lus depuis l'environnement, sinon créés au premier lancement dans `instance/` (ignoré par Git) :

| Variable | Rôle |
|---|---|
| `MASTER_KEY` | clé maître AES-256 (base64) qui enveloppe la clé de chaque fichier |
| `SECRET_KEY` | signature du cookie de session |
| `CA_PASSPHRASE` | chiffrement de la clé privée de l'AC locale |

`init_db.py` efface tous les comptes et fichiers. Si `instance/` est supprimé, les fichiers déjà déposés deviennent illisibles (clé maître perdue) : relancer `init_db.py`.

## Tests

```
python -m pytest tests -v
```

48 tests : 17 tests unitaires cryptographie / PKI et 31 tests de non-régression de l'application (matrice de tests de la fiche projet).

## Campagne d'attaques (avant / après)

Uniquement sur l'application locale. Lancer la version vulnérable (branche `vulnerable`, port 5000) et la version sécurisée (port 5443), par exemple dans deux dossiers avec `git worktree add ../vuln vulnerable`, puis :

```
python attacks/run_attacks.py --url http://127.0.0.1:5000 --label vulnerable
python attacks/run_attacks.py --url https://127.0.0.1:5443 --label secure --ca pki/ca/ca.cert.pem
python attacks/steal_db.py --db ../vuln/app.db --storage ../vuln/storage --label vulnerable
python attacks/steal_db.py --label secure
```

Résultat attendu : 13 attaques réussies sur la version vulnérable, 0 sur la version sécurisée. Les preuves sont écrites dans `docs/preuves/`. Les rapports OWASP ZAP sont dans `docs/preuves/zap/`.

## Scénario de démonstration

1. Bob se connecte, ouvre « Vérifier » sur le contrat d'Alice : certificat, clé, déchiffrement, intégrité et signature sont OK.
2. Falsification : modifier un octet du fichier `.bin` dans `storage/`, recliquer sur « Vérifier » : échec signalé et journalisé (page « Journal »).
3. Attaque bloquée : en tant qu'un autre utilisateur, ouvrir `/download/<identifiant du contrat>` : erreur 403.
4. « Comparer » : vérifier un fichier local par rapport à la référence de la plateforme.
5. « Partager » puis « Révoquer » : le destinataire perd l'accès.

## Structure

```
app/            routes, contre-mesures Web (websec.py), journal chaîné (audit.py), templates
security/       crypto.py (AES-GCM, enveloppement, ECDH, PBKDF2), hashing.py, signature.py,
                certificates.py (AC locale, X.509), keystore.py (secrets), tls.py (certificat serveur)
pki/            scripts OpenSSL : init_ca.sh, issue_cert.sh, issue_server_cert.sh
attacks/        campagne d'attaques et vol de base
tests/          tests unitaires et de non-régression
docs/           rapport d'audit, failles, preuves (journaux, captures, rapports ZAP)
```
