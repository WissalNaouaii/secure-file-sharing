"""Tests de non-régression de la VERSION SÉCURISÉE.

Reprend la matrice de tests minimale de la fiche projet (section 12) et vérifie que
les fonctionnalités normales restent intactes après les correctifs.
Lancement : python -m pytest tests -v
"""
import datetime as dt
import glob
import io
import os
import re
import sqlite3

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from app import create_app, routes, websec
from app import audit as audit_log
from app.db import init_db
from security import certificates as pki
from security import crypto, hashing, signature

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PDF = b"%PDF-1.4\n% contrat fictif de test\n%%EOF\n"
PW = {"alice": "Alice-Test-2026!", "bob": "Bob-Test-2026!", "eve": "Eve-Test-2026!"}


# ------------------------------------------------------------- outils ----
class Browser:
    def __init__(self, app):
        self.c = app.test_client()

    def get(self, path):
        return self.c.get(path, base_url="https://localhost")

    def token(self, path):
        m = re.search(r'name="csrf_token" value="([^"]+)"', self.get(path).get_data(as_text=True))
        return m.group(1)

    def post(self, path, data=None, form_page=None, csrf=True, **kw):
        data = dict(data or {})
        if csrf:
            data["csrf_token"] = self.token(form_page or path)
        return self.c.post(path, data=data, base_url="https://localhost", **kw)

    def login(self, who):
        return self.post("/login", {"email": f"{who}@example.com", "password": PW[who]})

    def upload(self, name, content=PDF):
        return self.post("/upload", {"file": (io.BytesIO(content), name)}, form_page="/upload",
                         content_type="multipart/form-data")


@pytest.fixture
def app(tmp_path):
    websec.reset_ip_failures()
    application = create_app({
        "DATABASE": str(tmp_path / "test.db"),
        "STORAGE_DIR": str(tmp_path / "storage"),
        "INSTANCE_DIR": str(tmp_path / "instance"),
        "CA_DIR": str(tmp_path / "ca"),
        "TESTING": True,
    })
    init_db(application.config["DATABASE"], os.path.join(ROOT, "schema.sql"))
    for who in PW:
        Browser(application).post("/register", {"email": f"{who}@example.com", "password": PW[who]})
    return application


def db(app):
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.row_factory = sqlite3.Row
    return conn


def file_id(app, name="contrat.pdf"):
    with db(app) as c:
        return c.execute("SELECT id FROM files WHERE original_name = ?", (name,)).fetchone()["id"]


@pytest.fixture
def shared(app):
    """Alice dépose contrat.pdf et le partage avec Bob. Retourne (alice, bob, fid)."""
    alice, bob = Browser(app), Browser(app)
    alice.login("alice")
    alice.upload("contrat.pdf")
    fid = file_id(app)
    alice.post(f"/share/{fid}", {"recipient_email": "bob@example.com"})
    bob.login("bob")
    return alice, bob, fid


def ca_of(app):
    return pki.load_ca(app.config["CA_DIR"], passphrase=app.config["CA_PASSPHRASE"])


def user_cert(ca_key, ca_cert, pub, email, before, after):
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, email)]))
         .issuer_name(ca_cert.subject).public_key(pub)
         .serial_number(x509.random_serial_number())
         .not_valid_before(before).not_valid_after(after)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, key_agreement=True,
                                      content_commitment=False, key_encipherment=False,
                                      data_encipherment=False, key_cert_sign=False,
                                      crl_sign=False, encipher_only=False,
                                      decipher_only=False), critical=True))
    return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


def alice_public_key(app):
    with db(app) as c:
        pem = c.execute("SELECT public_key_pem FROM users WHERE email='alice@example.com'").fetchone()[0]
    return serialization.load_pem_public_key(pem.encode())


def set_alice_cert(app, pem):
    with db(app) as c:
        c.execute("UPDATE users SET certificate_pem = ? WHERE email = 'alice@example.com'", (pem,))


def audit_results(app, action):
    with db(app) as c:
        return [r["result"] for r in c.execute("SELECT result FROM audit_log WHERE action = ?", (action,))]


# ---------------------------------------- matrice de tests (fiche, §12) ----
def test_fichier_intact_integrite_et_signature_valides(shared):
    _, bob, fid = shared
    page = bob.get(f"/verify/{fid}").get_data(as_text=True)
    assert "Intégrité vérifiée, signature valide" in page
    r = bob.get(f"/download/{fid}")
    assert r.status_code == 200 and r.data == PDF


def test_fichier_modifie_d_un_octet_detecte_et_journalise(app, shared):
    _, bob, fid = shared
    blob = glob.glob(os.path.join(app.config["STORAGE_DIR"], "*.bin"))[0]
    data = bytearray(open(blob, "rb").read())
    data[3] ^= 0x01
    open(blob, "wb").write(bytes(data))
    assert "Échec de vérification" in bob.get(f"/verify/{fid}").get_data(as_text=True)
    assert bob.get(f"/download/{fid}").status_code == 409
    assert any(r.startswith("FAIL") for r in audit_results(app, "verify"))


def test_empreinte_modifiee_en_base_detectee_par_la_signature(app, shared):
    _, bob, fid = shared
    autre = hashing.sha256_bytes(b"contenu remplace")
    with db(app) as c:
        c.execute("UPDATE files SET sha256_hash = ? WHERE id = ?", (autre, fid))
    page = bob.get(f"/verify/{fid}").get_data(as_text=True)
    assert "Signature invalide" in page
    assert bob.get(f"/download/{fid}").status_code == 409


def test_signature_produite_par_un_autre_utilisateur_rejetee(app, shared):
    _, bob, fid = shared
    with db(app) as c:
        blob = c.execute("SELECT encrypted_private_key FROM users WHERE email='bob@example.com'").fetchone()[0]
        h = c.execute("SELECT sha256_hash FROM files WHERE id = ?", (fid,)).fetchone()[0]
        bob_key = crypto.decrypt_private_key(blob, PW["bob"])
        c.execute("UPDATE files SET signature = ? WHERE id = ?", (signature.sign_hash(bob_key, h), fid))
    assert "Signature invalide" in bob.get(f"/verify/{fid}").get_data(as_text=True)


def test_certificat_expire_refuse(app, shared):
    _, bob, fid = shared
    ca_key, ca_cert = ca_of(app)
    now = dt.datetime.now(dt.timezone.utc)
    set_alice_cert(app, user_cert(ca_key, ca_cert, alice_public_key(app), "alice@example.com",
                                  now - dt.timedelta(days=30), now - dt.timedelta(days=1)))
    page = bob.get(f"/verify/{fid}").get_data(as_text=True)
    assert "Certificat expiré" in page
    assert bob.get(f"/download/{fid}").status_code == 409


def test_certificat_signe_par_une_ac_inconnue_refuse(app, shared, tmp_path):
    _, bob, fid = shared
    fake_key, fake_cert = pki.create_ca(ca_dir=str(tmp_path / "fausse_ac"))   # même nom d'AC
    now = dt.datetime.now(dt.timezone.utc)
    set_alice_cert(app, user_cert(fake_key, fake_cert, alice_public_key(app), "alice@example.com",
                                  now - dt.timedelta(minutes=1), now + dt.timedelta(days=30)))
    page = bob.get(f"/verify/{fid}").get_data(as_text=True)
    assert "forgé" in page
    assert bob.get(f"/download/{fid}").status_code == 409


def test_acces_au_fichier_d_autrui_par_l_url_refuse_403(app, shared):
    _, _, fid = shared
    eve = Browser(app)
    eve.login("eve")
    for path in (f"/download/{fid}", f"/verify/{fid}", f"/compare/{fid}", f"/share/{fid}"):
        assert eve.get(path).status_code == 403, path
    assert eve.post(f"/share/{fid}", {"recipient_email": "eve@example.com"},
                    form_page="/dashboard").status_code == 403
    assert eve.post(f"/delete/{fid}", form_page="/dashboard").status_code == 403
    assert eve.get("/download/00000000-0000-0000-0000-000000000000").status_code == 403
    assert "DENIED" in audit_results(app, "access")


def test_le_destinataire_ne_peut_ni_partager_ni_supprimer(app, shared):
    _, bob, fid = shared
    assert bob.post(f"/share/{fid}", {"recipient_email": "eve@example.com"},
                    form_page="/dashboard").status_code == 403
    assert bob.post(f"/delete/{fid}", form_page="/dashboard").status_code == 403


# ------------------------------------------- fonctionnalités normales ----
def test_revocation_du_partage(app, shared):
    alice, bob, fid = shared
    with db(app) as c:
        sid = c.execute("SELECT id FROM shares WHERE file_id = ?", (fid,)).fetchone()[0]
    alice.post(f"/revoke/{sid}", form_page=f"/share/{fid}")
    assert bob.get(f"/download/{fid}").status_code == 403
    with db(app) as c:
        assert c.execute("SELECT wrapped_key_for_recipient FROM shares WHERE id = ?",
                         (sid,)).fetchone()[0] == b""


def test_suppression_par_le_proprietaire(app, shared):
    alice, bob, fid = shared
    alice.post(f"/delete/{fid}", form_page="/dashboard")
    assert glob.glob(os.path.join(app.config["STORAGE_DIR"], "*.bin")) == []
    assert bob.get(f"/download/{fid}").status_code == 403


def test_comparaison_d_un_fichier_local(shared):
    _, bob, fid = shared
    same = bob.post(f"/compare/{fid}", {"file": (io.BytesIO(PDF), "local.pdf")},
                    content_type="multipart/form-data").get_data(as_text=True)
    assert "Fichier identique" in same
    diff = bob.post(f"/compare/{fid}", {"file": (io.BytesIO(PDF + b" "), "local.pdf")},
                    content_type="multipart/form-data").get_data(as_text=True)
    assert "Fichier différent" in diff


def test_nonce_et_chiffre_differents_pour_deux_depots_identiques(app):
    alice = Browser(app)
    alice.login("alice")
    alice.upload("a.pdf")
    alice.upload("b.pdf")
    with db(app) as c:
        rows = c.execute("SELECT nonce, stored_name FROM files").fetchall()
    assert rows[0]["nonce"] != rows[1]["nonce"]
    blobs = [open(os.path.join(app.config["STORAGE_DIR"], r["stored_name"]), "rb").read() for r in rows]
    assert blobs[0] != blobs[1] and PDF not in blobs[0]


def test_aucune_cle_ni_contenu_en_clair_sur_disque(app, shared):
    raw = open(app.config["DATABASE"], "rb").read()
    assert b"PRIVATE KEY" not in raw
    with db(app) as c:
        cols = {r["name"] for r in c.execute("PRAGMA table_info(files)")}
    assert "aes_key" not in cols
    for blob in glob.glob(os.path.join(app.config["STORAGE_DIR"], "*.bin")):
        assert b"contrat fictif" not in open(blob, "rb").read()


# --------------------------------------------------------- correctifs ----
def test_injection_sql_dans_la_connexion_echoue(app):
    x = Browser(app)
    r = x.post("/login", {"email": "' OR '1'='1' -- ", "password": "x"})
    assert r.status_code == 401 and "SQL" not in r.get_data(as_text=True)


def test_injection_sql_empilee_a_l_inscription_refusee(app):
    r = Browser(app).post("/register", {
        "email": "x@evil.example', 'x'); UPDATE users SET password_hash='h'; --",
        "password": "Pirate-Test-2026!"})
    assert r.status_code == 400
    with db(app) as c:
        assert c.execute("SELECT COUNT(*) FROM users WHERE password_hash = 'h'").fetchone()[0] == 0


def test_post_sans_jeton_csrf_refuse(app, shared):
    alice, _, fid = shared
    r = alice.post(f"/share/{fid}", {"recipient_email": "eve@example.com"}, csrf=False)
    assert r.status_code == 400
    eve = Browser(app)
    eve.login("eve")
    assert "contrat.pdf" not in eve.get("/dashboard").get_data(as_text=True)


def test_cinq_echecs_verrouillent_le_compte(app):
    x = Browser(app)
    for i in range(5):
        assert x.post("/login", {"email": "bob@example.com", "password": f"Faux-{i}-2026!"}).status_code == 401
    r = x.login("bob")
    assert r.status_code == 429 and "bloqué" in r.get_data(as_text=True)


def test_message_generique_pas_d_enumeration(app):
    x = Browser(app)
    a = x.post("/login", {"email": "inconnu@example.com", "password": "x"}).get_data(as_text=True)
    b = x.post("/login", {"email": "bob@example.com", "password": "x"}).get_data(as_text=True)
    assert "Email ou mot de passe incorrect." in a and "Email ou mot de passe incorrect." in b


def test_session_invalide_apres_deconnexion(app):
    bob = Browser(app)
    bob.login("bob")
    stolen = bob.c.get_cookie("ss_session", domain="localhost").value
    bob.post("/logout", form_page="/dashboard")
    thief = Browser(app)
    thief.c.set_cookie("ss_session", stolen, domain="localhost", secure=True)
    assert thief.get("/dashboard").status_code == 302


def test_cookie_de_session_durci(app):
    r = Browser(app).login("bob")
    cookie = r.headers["Set-Cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie


@pytest.mark.parametrize("name,content", [
    ("shell.php", b"<?php echo 1; ?>"),
    ("facture.pdf.exe", b"MZ"),
    ("rapport.pdf", b"<html><script>alert(1)</script></html>"),
    ("../../etc/passwd.pdf", PDF),
    ("<img src=x onerror=alert(1)>.pdf", PDF),
    ("note.php.pdf", PDF),
    ("vide.pdf", b""),
])
def test_televersements_malveillants_refuses(app, name, content):
    alice = Browser(app)
    alice.login("alice")
    r = alice.upload(name, content)
    assert r.status_code == 400 and "Fichier refusé" in r.get_data(as_text=True)
    with db(app) as c:
        assert c.execute("SELECT COUNT(*) FROM files").fetchone()[0] == 0


def test_fichier_de_plus_de_10_mo_refuse(app):
    alice = Browser(app)
    alice.login("alice")
    alice.upload("gros.pdf", PDF + b"0" * (11 * 1024 * 1024))
    with db(app) as c:
        assert c.execute("SELECT COUNT(*) FROM files").fetchone()[0] == 0


def test_mot_de_passe_faible_refuse(app):
    r = Browser(app).post("/register", {"email": "faible@example.com", "password": "password123"})
    assert r.status_code == 400


def test_en_tetes_de_securite(app):
    r = Browser(app).get("/login")
    assert "script-src 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_journal_chaine_detecte_une_falsification(app, shared):
    with db(app) as c:
        assert audit_log.verify_chain(c) == (True, None)
        c.execute("UPDATE audit_log SET result = 'FALSIFIÉ' WHERE id = 2")
        intact, broken = audit_log.verify_chain(c)
    assert not intact and broken == 2
