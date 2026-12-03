"""Attaque A13 (V9, V10) : vol de la base de données et du dossier storage/.

Scénario : l'attaquant récupère une copie de app.db et de storage/ (sauvegarde volée,
disque perdu), mais PAS les secrets du serveur (variable MASTER_KEY ou instance/).
Il tente de déchiffrer les fichiers et de récupérer les clés privées des utilisateurs.

Usage : python attacks/steal_db.py --db app.db --storage storage --label secure
"""
import argparse
import datetime as dt
import os
import sqlite3

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--db", default="app.db")
    p.add_argument("--storage", default="storage")
    p.add_argument("--label", required=True, choices=["vulnerable", "secure"])
    p.add_argument("--out", default=os.path.join("docs", "preuves"))
    args = p.parse_args()

    conn = sqlite3.connect(args.db)
    conn.row_factory = sqlite3.Row
    file_cols = {r["name"] for r in conn.execute("PRAGMA table_info(files)")}
    user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}

    files = conn.execute("SELECT * FROM files").fetchall()
    decrypted = 0
    for f in files:
        if "aes_key" not in file_cols:
            continue           # seule une clé enveloppée est en base : inutilisable sans la clé maître
        try:
            with open(os.path.join(args.storage, f["stored_name"]), "rb") as fh:
                AESGCM(f["aes_key"]).decrypt(f["nonce"], fh.read(), None)
            decrypted += 1
        except (InvalidTag, OSError, ValueError):
            pass

    users = conn.execute("SELECT * FROM users").fetchall()
    keys = 0
    for u in users:
        pem = u["private_key_pem"] if "private_key_pem" in user_cols else None
        if pem:
            try:
                serialization.load_pem_private_key(pem.encode(), password=None)
                keys += 1
            except ValueError:
                pass
    conn.close()

    success = decrypted > 0 or keys > 0
    verdict = "RÉUSSIE" if success else "BLOQUÉE"
    lines = [f"# A13 : vol de la base et du stockage, version {args.label}", "",
             f"Exécutée le {dt.datetime.now():%Y-%m-%d %H:%M}", "",
             f"- Fichiers déchiffrés avec les seules données volées : **{decrypted}/{len(files)}**",
             f"- Clés privées de signature récupérées en clair : **{keys}/{len(users)}**",
             f"- Colonnes de clés présentes dans `files` : "
             f"{', '.join(sorted(c for c in file_cols if 'key' in c))}",
             f"- Colonnes de clés présentes dans `users` : "
             f"{', '.join(sorted(c for c in user_cols if 'key' in c))}",
             f"- Résultat : **{verdict}**"]
    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, f"vol_base_{args.label}.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"A13  {verdict:8} fichiers déchiffrés {decrypted}/{len(files)}, "
          f"clés privées {keys}/{len(users)}  -> {path}")


if __name__ == "__main__":
    main()
