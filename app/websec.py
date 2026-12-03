"""Contre-mesures Web de la version sécurisée.

- Sessions côté serveur (V4) : le cookie ne contient qu'un jeton aléatoire ;
  la table `sessions` en garde le haché. Déconnexion = suppression côté serveur,
  donc un cookie copié devient inutilisable.
- Jetons CSRF (V3) : un jeton par session, vérifié en temps constant sur chaque POST.
- Limitation des tentatives (V6) : verrouillage du compte après 5 échecs,
  plus un plafond par adresse IP contre la pulvérisation de mots de passe.
- Validation des entrées (V1, V2, V11, V15) : email, politique de mots de passe,
  nom, extension, taille et contenu des fichiers déposés.
"""
import datetime as dt
import hashlib
import hmac
import re
import secrets
import threading
import time

from flask import abort, current_app, g, request, session

from . import audit
from .db import get_db

MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 15
SESSION_MINUTES = 30
IP_MAX_FAILURES = 30          # échecs par IP dans la fenêtre (pulvérisation)
IP_WINDOW_SECONDS = 15 * 60

# Clés privées déchiffrées à la connexion : en mémoire seulement, jamais sur disque.
_KEYRING = {}
_IP_FAILURES = {}
_LOCK = threading.Lock()


def now_utc():
    return dt.datetime.now(dt.timezone.utc)


def iso(d):
    return d.isoformat(timespec="seconds")


def client_ip():
    return request.remote_addr or "-"


def log(action, result, target=None, user_id=None):
    conn = get_db()
    audit.write(conn, action, result,
                user_id=user_id if user_id is not None else getattr(g, "user_id", None),
                target=target, ip=client_ip())
    conn.close()


# ------------------------------------------------------------ sessions ----
def _hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(user_id, private_key):
    """Régénère complètement la session après authentification (anti-fixation)."""
    session.clear()
    token = secrets.token_urlsafe(32)
    created = now_utc()
    conn = get_db()
    conn.execute("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) "
                 "VALUES (?, ?, ?, ?)",
                 (_hash_token(token), user_id, iso(created),
                  iso(created + dt.timedelta(minutes=SESSION_MINUTES))))
    conn.commit()
    conn.close()
    session.permanent = True
    session["sid"] = token
    session["csrf"] = secrets.token_urlsafe(32)
    with _LOCK:
        _KEYRING[_hash_token(token)] = private_key


def end_session():
    token = session.get("sid")
    if token:
        conn = get_db()
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash_token(token),))
        conn.commit()
        conn.close()
        with _LOCK:
            _KEYRING.pop(_hash_token(token), None)
    session.clear()


def load_session():
    """Avant chaque requête : retrouve l'utilisateur à partir du jeton, sinon rien."""
    g.user = None
    g.user_id = None
    token = session.get("sid")
    if not token:
        return
    th = _hash_token(token)
    conn = get_db()
    row = conn.execute("SELECT s.expires_at, u.* FROM sessions s JOIN users u ON u.id = s.user_id "
                       "WHERE s.token_hash = ?", (th,)).fetchone()
    with _LOCK:
        key = _KEYRING.get(th)
    if row is None or key is None or dt.datetime.fromisoformat(row["expires_at"]) < now_utc():
        # session inconnue, expirée, ou serveur redémarré (clé privée perdue) : reconnexion
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (th,))
        conn.commit()
        conn.close()
        with _LOCK:
            _KEYRING.pop(th, None)
        session.clear()
        return
    # expiration glissante : 30 min d'inactivité
    conn.execute("UPDATE sessions SET expires_at = ? WHERE token_hash = ?",
                 (iso(now_utc() + dt.timedelta(minutes=SESSION_MINUTES)), th))
    conn.commit()
    conn.close()
    g.user = row
    g.user_id = row["id"]
    g.private_key = key


# ---------------------------------------------------------------- CSRF ----
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    if request.method != "POST":
        return
    expected = session.get("csrf", "")
    sent = request.form.get("csrf_token", "")
    if not expected or not hmac.compare_digest(expected, sent):
        log("csrf", "BLOCKED", target=request.path)
        abort(400, description="Jeton CSRF manquant ou invalide.")
    # Défense en profondeur : une origine explicite et différente est refusée.
    # (« null » est envoyé par certains navigateurs selon la politique de référent ;
    #  le jeton, déjà vérifié ci-dessus, reste la protection principale.)
    origin = request.headers.get("Origin")
    if origin and origin != "null" and origin.rstrip("/") != request.host_url.rstrip("/"):
        log("csrf", "BLOCKED origin", target=origin[:100])
        abort(400, description="Origine de la requête refusée.")


# ------------------------------------------------------- force brute ----
def ip_blocked():
    ip = client_ip()
    cutoff = time.time() - IP_WINDOW_SECONDS
    with _LOCK:
        hits = [t for t in _IP_FAILURES.get(ip, []) if t > cutoff]
        _IP_FAILURES[ip] = hits
        return len(hits) >= IP_MAX_FAILURES


def record_ip_failure():
    with _LOCK:
        _IP_FAILURES.setdefault(client_ip(), []).append(time.time())


def reset_ip_failures():
    with _LOCK:
        _IP_FAILURES.clear()


# ---------------------------------------------------------- validation ----
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}$")


def valid_email(email):
    return bool(EMAIL_RE.fullmatch(email or "")) and len(email) <= 254


def password_problems(password):
    """Politique : 12 à 64 caractères, majuscule, minuscule, chiffre, symbole."""
    problems = []
    if not 12 <= len(password) <= 64:
        problems.append("entre 12 et 64 caractères")
    if not re.search(r"[A-Z]", password):
        problems.append("une majuscule")
    if not re.search(r"[a-z]", password):
        problems.append("une minuscule")
    if not re.search(r"\d", password):
        problems.append("un chiffre")
    if not re.search(r"[^A-Za-z0-9]", password):
        problems.append("un symbole")
    return problems


ALLOWED_EXTENSIONS = {"pdf", "txt", "png", "jpg", "jpeg", "docx", "xlsx"}
DANGEROUS_PARTS = {"php", "phtml", "exe", "js", "html", "htm", "svg", "sh", "bat",
                   "cmd", "ps1", "py", "jsp", "asp", "aspx", "dll", "vbs"}
NAME_RE = re.compile(r"^[\w\- ().À-ÿ]{1,100}$")
MAGIC = {
    "pdf": (b"%PDF-",),
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "docx": (b"PK\x03\x04",),
    "xlsx": (b"PK\x03\x04",),
}


def check_upload(filename, data):
    """Retourne (nom_nettoyé, None) ou (None, raison_du_refus)."""
    name = (filename or "").strip()
    if not name:
        return None, "nom de fichier vide"
    if "/" in name or "\\" in name or ".." in name or "\x00" in name:
        return None, "chemin interdit dans le nom"
    if not NAME_RE.fullmatch(name):
        return None, "caractères non autorisés dans le nom"
    parts = name.lower().split(".")
    if len(parts) < 2:
        return None, "extension manquante"
    ext = parts[-1]
    if ext not in ALLOWED_EXTENSIONS:
        return None, f"extension .{ext} non autorisée"
    if any(p in DANGEROUS_PARTS for p in parts[1:-1]):
        return None, "double extension suspecte"
    if not data:
        return None, "fichier vide"
    if len(data) > current_app.config["MAX_FILE_BYTES"]:
        return None, "fichier trop volumineux (10 Mo maximum)"
    if ext == "txt":
        if b"\x00" in data:
            return None, "contenu binaire dans un .txt"
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return None, "le .txt n'est pas du texte UTF-8"
        if re.search(rb"<\s*(script|html|iframe|svg)", data[:4096], re.I):
            return None, "contenu HTML ou script dans un .txt"
    elif not any(data.startswith(m) for m in MAGIC[ext]):
        return None, f"le contenu ne correspond pas à un .{ext} (type falsifié)"
    return name, None
