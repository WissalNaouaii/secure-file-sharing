"""Jeu de données de démonstration (fictif) pour la version sécurisée.

Crée Alice et Bob, Alice dépose un contrat et le partage avec Bob.
Usage : python init_db.py puis python seed.py
"""
import io
import re

from app import create_app

ALICE = ("alice@example.com", "Alice-Demo-2026!")
BOB = ("bob@example.com", "Bob-Demo-2026!")
PDF = b"%PDF-1.4\n% Contrat de demonstration (donnees fictives)\n%%EOF\n"


def csrf(client, path):
    html = client.get(path, base_url="https://localhost").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def post(client, path, data, **kw):
    data = dict(data, csrf_token=csrf(client, path))
    return client.post(path, data=data, base_url="https://localhost", **kw)


def main():
    app = create_app()
    for email, password in (ALICE, BOB):
        with app.test_client() as c:
            post(c, "/register", {"email": email, "password": password})

    with app.test_client() as c:
        post(c, "/login", {"email": ALICE[0], "password": ALICE[1]})
        post(c, "/upload", {"file": (io.BytesIO(PDF), "contrat_demo.pdf")},
             content_type="multipart/form-data")
        page = c.get("/dashboard", base_url="https://localhost").get_data(as_text=True)
        file_id = re.search(r"/share/([0-9a-f-]{36})", page).group(1)
        post(c, f"/share/{file_id}", {"recipient_email": BOB[0]})

    print("Comptes de démonstration créés :")
    print("  ", ALICE[0], "/", ALICE[1])
    print("  ", BOB[0], "/", BOB[1])
    print("Alice a déposé contrat_demo.pdf et l'a partagé avec Bob.")


if __name__ == "__main__":
    main()
