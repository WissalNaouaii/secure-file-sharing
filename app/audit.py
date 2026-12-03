"""Journal d'audit horodaté et chaîné (contre-mesure R3, exigences 11 et 12).

Chaque ligne stocke le haché SHA-256 de la ligne précédente : modifier ou
supprimer une ligne casse la chaîne, ce que verify_chain() détecte.
Aucune donnée sensible n'est journalisée (ni mot de passe, ni clé, ni contenu).
"""
import datetime as dt
import hashlib

GENESIS = "0" * 64


def _row_digest(prev_hash, ts, user_id, action, target, result, ip):
    material = "|".join(str(x if x is not None else "") for x in
                        (prev_hash, ts, user_id, action, target, result, ip))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def write(conn, action, result, user_id=None, target=None, ip=None):
    ts = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    last = conn.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last["row_hash"] if last else GENESIS
    row_hash = _row_digest(prev_hash, ts, user_id, action, target, result, ip)
    conn.execute(
        "INSERT INTO audit_log (timestamp, user_id, action, target, result, ip, prev_hash, row_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (ts, user_id, action, target, result, ip, prev_hash, row_hash))
    conn.commit()


def verify_chain(conn):
    """Retourne (True, None) si la chaîne est intacte, sinon (False, id_de_la_ligne_cassée)."""
    prev = GENESIS
    for row in conn.execute("SELECT * FROM audit_log ORDER BY id"):
        expected = _row_digest(prev, row["timestamp"], row["user_id"], row["action"],
                               row["target"], row["result"], row["ip"])
        if row["prev_hash"] != prev or row["row_hash"] != expected:
            return False, row["id"]
        prev = row["row_hash"]
    return True, None
