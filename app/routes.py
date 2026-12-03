"""Routes — VERSION SÉCURISÉE (Livrable 3, branche secure).

Correctifs par rapport à la branche vulnerable (voir docs/vulnerabilities_known.md) :
- V1/V2  toutes les requêtes SQL sont paramétrées (?)
- V3     jeton CSRF vérifié sur chaque POST (app/websec.py)
- V4     sessions côté serveur, cookies durcis, régénération, expiration
- V6/V7  verrouillage après 5 échecs, messages génériques
- V8     droits vérifiés côté serveur à chaque requête (propriétaire ou partage actif)
- V9     clé de fichier enveloppée par la clé maître ; partage hybride ECDH -> HKDF -> AES-GCM
- V10    clé privée chiffrée par le mot de passe (PBKDF2 + AES-GCM), déchiffrée en mémoire
- V11    liste blanche d'extensions, contrôle du contenu, 10 Mo maximum
- V12    échappement Jinja2 + Content-Security-Policy
- V15    politique de mots de passe
"""
import io
import os
import uuid

import bcrypt
from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, send_file, url_for)

from security import certificates as pki
from security import crypto, hashing, signature

from . import audit, websec
from .db import get_db

bp = Blueprint("main", __name__)

# Haché factice : même coût bcrypt quand l'email n'existe pas (pas d'énumération par le temps)
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password-for-timing", bcrypt.gensalt(12))
_CA_CACHE = {}


# ---------------------------------------------------------------- outils ----
def get_ca():
    """Charge l'AC locale (clé chiffrée par passphrase), la crée au premier lancement."""
    ca_dir = current_app.config["CA_DIR"]
    if ca_dir not in _CA_CACHE:
        passphrase = current_app.config["CA_PASSPHRASE"]
        if os.path.exists(os.path.join(ca_dir, "ca.cert.pem")):
            _CA_CACHE[ca_dir] = pki.load_ca(ca_dir, passphrase=passphrase)
        else:
            _CA_CACHE[ca_dir] = pki.create_ca(ca_dir=ca_dir, passphrase=passphrase)
    return _CA_CACHE[ca_dir]


def login_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Veuillez vous connecter.")
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)
    return wrapped


def load_file_for_current_user(file_id, owner_only=False):
    """Contrôle d'accès côté serveur (V8).

    Retourne (fichier, partage) si l'utilisateur est propriétaire ou destinataire
    d'un partage actif. Sinon 403 — y compris pour un identifiant inexistant,
    pour ne pas révéler quels fichiers existent.
    """
    conn = get_db()
    f = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    share = None
    if f is not None and f["owner_id"] != g.user_id and not owner_only:
        share = conn.execute(
            "SELECT * FROM shares WHERE file_id = ? AND recipient_id = ? AND revoked_at IS NULL",
            (file_id, g.user_id)).fetchone()
    conn.close()
    allowed = f is not None and (f["owner_id"] == g.user_id or share is not None)
    if not allowed:
        websec.log("access", "DENIED", target=str(file_id)[:64])
        abort(403)
    return f, share


def open_and_verify(file_row, share_row):
    """Flux B du cahier des charges : certificat -> clé -> GCM -> SHA-256 -> ECDSA.

    Retourne (clair ou None, contrôles, infos du certificat).
    """
    checks = []
    conn = get_db()
    owner = conn.execute("SELECT * FROM users WHERE id = ?", (file_row["owner_id"],)).fetchone()
    conn.close()

    # 1. Certificat du propriétaire : chaîne, dates, usage, identité
    cert = cert_info = None
    try:
        _, ca_cert = get_ca()
        cert = pki.verify_certificate(owner["certificate_pem"].encode(), ca_cert,
                                      expected_email=owner["email"])
        cert_info = pki.certificate_info(cert)
        checks.append(("Certificat du propriétaire", True,
                       "Émis par l'AC locale, valide, identité conforme"))
    except pki.CertificateError as exc:
        checks.append(("Certificat du propriétaire", False, str(exc)))

    # 2. Clé du fichier : clé maître pour le propriétaire, ECDH pour le destinataire
    file_key = None
    try:
        if share_row is None:
            file_key = crypto.unwrap_key(current_app.config["MASTER_KEY"], file_row["wrapped_key"])
        elif cert is not None:
            file_key = crypto.unwrap_key_as_recipient(
                g.private_key, pki.certificate_public_key(cert),
                share_row["wrapped_key_for_recipient"])
        if file_key is None:
            raise crypto.IntegrityError("certificat du propriétaire refusé")
        checks.append(("Clé du fichier", True, "Clé enveloppée récupérée"))
    except (crypto.IntegrityError, ValueError) as exc:
        checks.append(("Clé du fichier", False, f"Impossible de récupérer la clé : {exc}"))

    # 3. Déchiffrement AES-256-GCM (l'identifiant du fichier est authentifié en AAD)
    plaintext = None
    if file_key is not None:
        try:
            plaintext = crypto.decrypt_file_from_disk(
                file_key, file_row["nonce"], current_app.config["STORAGE_DIR"],
                file_row["stored_name"], aad=file_row["id"].encode())
            checks.append(("Déchiffrement AES-256-GCM", True, "Tag d'authentification valide"))
        except (crypto.IntegrityError, ValueError, OSError) as exc:
            checks.append(("Déchiffrement AES-256-GCM", False, str(exc)))
    else:
        checks.append(("Déchiffrement AES-256-GCM", False, "Non réalisé (pas de clé)"))

    # 4. Empreinte SHA-256 recalculée et comparée en temps constant
    if plaintext is not None:
        ok = hashing.verify_hash(plaintext, file_row["sha256_hash"])
        checks.append(("Intégrité SHA-256", ok,
                       "Intégrité vérifiée" if ok else "Échec de vérification : empreinte différente"))
    else:
        checks.append(("Intégrité SHA-256", False, "Non vérifiable (déchiffrement impossible)"))

    # 5. Signature ECDSA de l'empreinte enregistrée (détecte aussi une empreinte modifiée en base)
    if cert is not None:
        ok = signature.verify_signature(pki.certificate_public_key(cert),
                                        file_row["signature"], file_row["sha256_hash"])
        checks.append(("Signature ECDSA P-256", ok,
                       f"Signature valide ({owner['email']})" if ok else "Signature invalide"))
    else:
        checks.append(("Signature ECDSA P-256", False, "Non vérifiable (certificat refusé)"))

    checks = [{"label": l, "ok": o, "detail": d} for l, o, d in checks]
    return plaintext, checks, cert_info


# -------------------------------------------------------------- public ----
@bp.route("/")
def index():
    return redirect(url_for("main.dashboard" if g.user else "main.login"))


# ---------------------------------------------------------------- auth ----
@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not websec.valid_email(email):
            flash("Adresse email invalide.")
            return render_template("register.html"), 400
        problems = websec.password_problems(password)
        if problems:
            flash("Mot de passe trop faible : il faut " + ", ".join(problems) + ".")
            return render_template("register.html"), 400

        conn = get_db()
        if conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
            conn.close()
            websec.log("register", "REJECTED doublon")
            flash("Impossible de créer ce compte avec ces informations.")
            return render_template("register.html"), 400

        pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode()
        ca_key, ca_cert = get_ca()
        private_key = signature.generate_keypair()
        cert_pem = pki.issue_user_certificate(private_key.public_key(), email, ca_key, ca_cert)
        user_id = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO users (id, email, password_hash, public_key_pem, encrypted_private_key, "
            "certificate_pem, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user_id, email, pw_hash, signature.public_key_pem(private_key).decode(),
             crypto.encrypt_private_key(private_key, password), cert_pem.decode(),
             websec.iso(websec.now_utc())))
        conn.commit()
        conn.close()
        websec.log("register", "success", user_id=user_id)
        flash("Compte créé, vous pouvez vous connecter.")
        return redirect(url_for("main.login"))
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        generic = "Email ou mot de passe incorrect."
        if websec.ip_blocked():
            websec.log("login", "BLOCKED ip")
            flash("Trop de tentatives depuis cette adresse. Réessayez plus tard.")
            return render_template("login.html"), 429

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        if user is None:
            bcrypt.checkpw(password.encode()[:72], _DUMMY_HASH)   # même durée qu'un vrai échec
            conn.close()
            websec.record_ip_failure()
            websec.log("login", "FAIL")
            flash(generic)
            return render_template("login.html"), 401

        now = websec.now_utc()
        if user["locked_until"] and websec.dt.datetime.fromisoformat(user["locked_until"]) > now:
            conn.close()
            websec.log("login", "BLOCKED compte verrouillé", user_id=user["id"])
            flash("Trop d'échecs : compte temporairement bloqué. Réessayez dans 15 minutes.")
            return render_template("login.html"), 429

        if not bcrypt.checkpw(password.encode()[:72], user["password_hash"].encode()):
            attempts = user["failed_attempts"] + 1
            locked = None
            if attempts >= websec.MAX_FAILED_ATTEMPTS:
                locked = websec.iso(now + websec.dt.timedelta(minutes=websec.LOCK_MINUTES))
                attempts = 0
            conn.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                         (attempts, locked, user["id"]))
            conn.commit()
            conn.close()
            websec.record_ip_failure()
            websec.log("login", "FAIL" + (" -> verrouillage" if locked else ""), user_id=user["id"])
            flash(generic)
            return render_template("login.html"), 401

        # Mot de passe correct : déchiffrement de la clé privée en mémoire uniquement
        try:
            private_key = crypto.decrypt_private_key(user["encrypted_private_key"], password)
        except crypto.IntegrityError:
            conn.close()
            websec.log("login", "FAIL clé privée", user_id=user["id"])
            flash(generic)
            return render_template("login.html"), 401
        conn.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                     (user["id"],))
        conn.commit()
        conn.close()
        websec.start_session(user["id"], private_key)
        websec.log("login", "success", user_id=user["id"])
        return redirect(url_for("main.dashboard"))
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    uid = g.user_id
    websec.end_session()
    if uid:
        websec.log("logout", "success", user_id=uid)
    flash("Vous êtes déconnecté.")
    return redirect(url_for("main.login"))


# ----------------------------------------------------------- dashboard ----
@bp.route("/dashboard")
@login_required
def dashboard():
    conn = get_db()
    owned = conn.execute(
        "SELECT f.*, (SELECT COUNT(*) FROM shares s WHERE s.file_id = f.id AND s.revoked_at IS NULL) "
        "AS share_count FROM files f WHERE owner_id = ? ORDER BY created_at DESC",
        (g.user_id,)).fetchall()
    shared = conn.execute(
        "SELECT f.*, u.email AS owner_email FROM files f "
        "JOIN shares s ON s.file_id = f.id JOIN users u ON u.id = f.owner_id "
        "WHERE s.recipient_id = ? AND s.revoked_at IS NULL ORDER BY s.granted_at DESC",
        (g.user_id,)).fetchall()
    conn.close()
    return render_template("dashboard.html", owned=owned, shared=shared)


# ------------------------------------------------------------ fichiers ----
@bp.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    """Flux A : validation, chiffrement, empreinte, signature, enveloppement de la clé."""
    if request.method == "POST":
        f = request.files.get("file")
        data = f.read() if f else b""
        name, reason = websec.check_upload(f.filename if f else "", data)
        if reason:
            websec.log("upload", "REJECTED " + reason)
            flash("Fichier refusé : " + reason + ".")
            return render_template("upload.html"), 400

        file_id = str(uuid.uuid4())
        file_key = crypto.generate_file_key()
        stored_name, nonce = crypto.encrypt_file_to_disk(
            file_key, data, current_app.config["STORAGE_DIR"], aad=file_id.encode())
        digest = hashing.sha256_bytes(data)
        sig = signature.sign_hash(g.private_key, digest)
        wrapped = crypto.wrap_key(current_app.config["MASTER_KEY"], file_key)
        del file_key

        conn = get_db()
        conn.execute(
            "INSERT INTO files (id, owner_id, original_name, stored_name, nonce, wrapped_key, "
            "sha256_hash, signature, size, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (file_id, g.user_id, name, stored_name, nonce, wrapped, digest, sig, len(data),
             websec.iso(websec.now_utc())))
        conn.commit()
        conn.close()
        websec.log("upload", "success", target=file_id)
        flash("Fichier chiffré, signé et déposé.")
        return redirect(url_for("main.dashboard"))
    return render_template("upload.html")


@bp.route("/verify/<file_id>")
@login_required
def verify(file_id):
    file_row, share_row = load_file_for_current_user(file_id)
    _, checks, cert_info = open_and_verify(file_row, share_row)
    ok = all(c["ok"] for c in checks)
    websec.log("verify", "success" if ok else "FAIL altération détectée", target=file_id)
    return render_template("verify.html", file=file_row, checks=checks,
                           cert_info=cert_info, all_ok=ok)


@bp.route("/download/<file_id>")
@login_required
def download(file_id):
    file_row, share_row = load_file_for_current_user(file_id)
    plaintext, checks, cert_info = open_and_verify(file_row, share_row)
    if plaintext is None or not all(c["ok"] for c in checks):
        websec.log("download", "FAIL vérification", target=file_id)
        return render_template("verify.html", file=file_row, checks=checks,
                               cert_info=cert_info, all_ok=False), 409
    websec.log("download", "success, vérifié", target=file_id)
    return send_file(io.BytesIO(plaintext), as_attachment=True,
                     download_name=file_row["original_name"],
                     mimetype="application/octet-stream")


@bp.route("/compare/<file_id>", methods=["GET", "POST"])
@login_required
def compare(file_id):
    """Exigence 10 : comparer un fichier local avec la référence de la plateforme."""
    file_row, share_row = load_file_for_current_user(file_id)
    result = None
    if request.method == "POST":
        local = request.files.get("file")
        data = local.read() if local else b""
        if not data:
            flash("Choisissez un fichier local à comparer.")
        else:
            local_hash = hashing.sha256_bytes(data)
            same = hashing.verify_hash(data, file_row["sha256_hash"])
            # la référence elle-même doit être authentique (signée par le propriétaire)
            _, checks, _ = open_and_verify(file_row, share_row)
            ref_ok = next(c["ok"] for c in checks if c["label"].startswith("Signature"))
            result = {"same": same, "ref_ok": ref_ok, "local_hash": local_hash}
            websec.log("compare", "identique" if same and ref_ok else "DIFFÉRENT", target=file_id)
    return render_template("compare.html", file=file_row, result=result)


@bp.route("/share/<file_id>", methods=["GET", "POST"])
@login_required
def share(file_id):
    """Flux C : seul le propriétaire partage ; la clé est réenveloppée pour le destinataire."""
    file_row, _ = load_file_for_current_user(file_id, owner_only=True)
    if request.method == "POST":
        email = request.form.get("recipient_email", "").strip().lower()
        conn = get_db()
        recipient = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not websec.valid_email(email) or recipient is None or recipient["id"] == g.user_id:
            conn.close()
            flash("Destinataire introuvable.")
            return redirect(url_for("main.share", file_id=file_id))
        if conn.execute("SELECT 1 FROM shares WHERE file_id = ? AND recipient_id = ? "
                        "AND revoked_at IS NULL", (file_id, recipient["id"])).fetchone():
            conn.close()
            flash("Ce fichier est déjà partagé avec cet utilisateur.")
            return redirect(url_for("main.share", file_id=file_id))
        try:
            _, ca_cert = get_ca()
            cert = pki.verify_certificate(recipient["certificate_pem"].encode(), ca_cert,
                                          expected_email=recipient["email"])
        except pki.CertificateError as exc:
            conn.close()
            websec.log("share", "REJECTED certificat destinataire", target=file_id)
            flash(f"Partage impossible : certificat du destinataire refusé ({exc}).")
            return redirect(url_for("main.share", file_id=file_id))
        file_key = crypto.unwrap_key(current_app.config["MASTER_KEY"], file_row["wrapped_key"])
        wrapped = crypto.wrap_key_for_recipient(g.private_key,
                                                pki.certificate_public_key(cert), file_key)
        del file_key
        conn.execute("INSERT INTO shares (id, file_id, recipient_id, wrapped_key_for_recipient, "
                     "granted_at) VALUES (?, ?, ?, ?, ?)",
                     (str(uuid.uuid4()), file_id, recipient["id"], wrapped,
                      websec.iso(websec.now_utc())))
        conn.commit()
        conn.close()
        websec.log("share", "success", target=file_id)
        flash("Fichier partagé avec " + email + ".")
        return redirect(url_for("main.share", file_id=file_id))

    conn = get_db()
    shares = conn.execute(
        "SELECT s.id, s.granted_at, u.email FROM shares s JOIN users u ON u.id = s.recipient_id "
        "WHERE s.file_id = ? AND s.revoked_at IS NULL ORDER BY s.granted_at", (file_id,)).fetchall()
    conn.close()
    return render_template("share.html", file=file_row, shares=shares)


@bp.route("/revoke/<share_id>", methods=["POST"])
@login_required
def revoke(share_id):
    conn = get_db()
    row = conn.execute("SELECT s.*, f.owner_id FROM shares s JOIN files f ON f.id = s.file_id "
                       "WHERE s.id = ?", (share_id,)).fetchone()
    if row is None or row["owner_id"] != g.user_id:
        conn.close()
        websec.log("revoke", "DENIED", target=share_id[:64])
        abort(403)
    # la copie enveloppée de la clé est effacée : le destinataire ne peut plus rien déchiffrer
    conn.execute("UPDATE shares SET revoked_at = ?, wrapped_key_for_recipient = X'' WHERE id = ?",
                 (websec.iso(websec.now_utc()), share_id))
    conn.commit()
    conn.close()
    websec.log("revoke", "success", target=row["file_id"])
    flash("Partage révoqué.")
    return redirect(url_for("main.share", file_id=row["file_id"]))


@bp.route("/delete/<file_id>", methods=["POST"])
@login_required
def delete(file_id):
    file_row, _ = load_file_for_current_user(file_id, owner_only=True)
    storage = current_app.config["STORAGE_DIR"]
    name = file_row["stored_name"]
    if os.path.basename(name) == name:
        try:
            os.remove(os.path.join(storage, name))
        except FileNotFoundError:
            pass
    conn = get_db()
    conn.execute("DELETE FROM files WHERE id = ?", (file_id,))   # partages supprimés en cascade
    conn.commit()
    conn.close()
    websec.log("delete", "success", target=file_id)
    flash("Fichier supprimé.")
    return redirect(url_for("main.dashboard"))


@bp.route("/journal")
@login_required
def journal():
    conn = get_db()
    rows = conn.execute("SELECT * FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 50",
                        (g.user_id,)).fetchall()
    intact, broken_at = audit.verify_chain(conn)
    conn.close()
    return render_template("journal.html", rows=rows, intact=intact, broken_at=broken_at)
