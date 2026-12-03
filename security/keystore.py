"""Chargement des secrets de l'application (jamais dans le code ni dans Git).

Ordre de recherche pour chaque secret :
  1. variable d'environnement (recommandé) ;
  2. fichier protégé dans instance/ (créé au premier lancement, ignoré par Git).

Secrets gérés :
  MASTER_KEY      clé maître AES-256 (base64) qui enveloppe les clés de fichier
  SECRET_KEY      clé de signature des cookies de session Flask
  CA_PASSPHRASE   passphrase qui chiffre la clé privée de l'AC locale
"""
import base64
import os
import secrets

from security.crypto import KEY_SIZE


def _read_or_create(instance_dir: str, filename: str, factory) -> str:
    os.makedirs(instance_dir, exist_ok=True)
    path = os.path.join(instance_dir, filename)
    if not os.path.exists(path):
        value = factory()
        # O_EXCL : ne jamais écraser un secret existant
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(value)
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


def master_key(instance_dir: str) -> bytes:
    raw = os.environ.get("MASTER_KEY") or _read_or_create(
        instance_dir, "master.key",
        lambda: base64.b64encode(os.urandom(KEY_SIZE)).decode())
    key = base64.b64decode(raw)
    if len(key) != KEY_SIZE:
        raise ValueError("MASTER_KEY doit faire 32 octets (base64)")
    return key


def secret_key(instance_dir: str) -> str:
    return os.environ.get("SECRET_KEY") or _read_or_create(
        instance_dir, "secret.key", lambda: secrets.token_urlsafe(48))


def ca_passphrase(instance_dir: str) -> bytes:
    return (os.environ.get("CA_PASSPHRASE") or _read_or_create(
        instance_dir, "ca.passphrase", lambda: secrets.token_urlsafe(32))).encode()
