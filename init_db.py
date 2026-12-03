"""Initialise la version sécurisée : base vide, secrets locaux, AC locale, certificat serveur.

Usage : python init_db.py
Attention : efface tous les comptes et fichiers existants.
"""
import glob
import os

from app import create_app
from app.db import init_db
from security import certificates as pki
from security.tls import issue_server_certificate


def main():
    app = create_app()
    cfg = app.config
    init_db(cfg["DATABASE"])
    for blob in glob.glob(os.path.join(cfg["STORAGE_DIR"], "*.bin")):
        os.remove(blob)

    ca_dir = cfg["CA_DIR"]
    if os.path.exists(os.path.join(ca_dir, "ca.cert.pem")):
        ca_key, ca_cert = pki.load_ca(ca_dir, passphrase=cfg["CA_PASSPHRASE"])
        print("AC locale existante réutilisée :", ca_dir)
    else:
        ca_key, ca_cert = pki.create_ca(ca_dir=ca_dir, passphrase=cfg["CA_PASSPHRASE"])
        print("AC locale créée (clé chiffrée par passphrase) :", ca_dir)
    cert_path, _ = issue_server_certificate(ca_key, ca_cert, cfg["INSTANCE_DIR"])

    print("Base initialisée :", cfg["DATABASE"])
    print("Certificat HTTPS du serveur :", cert_path)
    print("Secrets locaux (hors Git) :", cfg["INSTANCE_DIR"])


if __name__ == "__main__":
    main()
