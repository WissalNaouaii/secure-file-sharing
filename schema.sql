-- Schéma de la VERSION SÉCURISÉE (branche secure)
-- Aucune clé en clair : clés de fichier enveloppées, clé privée chiffrée par le mot de passe.

PRAGMA foreign_keys = ON;

DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS shares;
DROP TABLE IF EXISTS files;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
    id                      TEXT PRIMARY KEY,           -- UUID
    email                   TEXT UNIQUE NOT NULL,
    password_hash           TEXT NOT NULL,              -- bcrypt, coût 12, sel unique
    public_key_pem          TEXT NOT NULL,              -- ECDSA P-256
    encrypted_private_key   BLOB NOT NULL,              -- sel || nonce || AES-GCM(PBKDF2(mot de passe))
    certificate_pem         TEXT NOT NULL,              -- X.509 émis par l'AC locale
    failed_attempts         INTEGER NOT NULL DEFAULT 0,
    locked_until            TEXT,                       -- ISO 8601 UTC, NULL si non verrouillé
    created_at              TEXT NOT NULL
);

CREATE TABLE files (
    id                      TEXT PRIMARY KEY,           -- UUID (non devinable)
    owner_id                TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    original_name           TEXT NOT NULL,              -- nom validé (liste blanche)
    stored_name             TEXT NOT NULL,              -- UUID.bin dans storage/
    nonce                   BLOB NOT NULL,              -- 96 bits, unique par chiffrement
    wrapped_key             BLOB NOT NULL,              -- clé du fichier enveloppée par la clé maître
    sha256_hash             TEXT NOT NULL,              -- empreinte du clair
    signature               BLOB NOT NULL,              -- ECDSA du propriétaire sur l'empreinte
    size                    INTEGER NOT NULL,
    created_at              TEXT NOT NULL
);

CREATE TABLE shares (
    id                          TEXT PRIMARY KEY,       -- UUID
    file_id                     TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    recipient_id                TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    wrapped_key_for_recipient   BLOB NOT NULL,          -- ECDH -> HKDF -> AES-GCM
    granted_at                  TEXT NOT NULL,
    revoked_at                  TEXT                    -- NULL = partage actif
);

CREATE TABLE sessions (
    token_hash              TEXT PRIMARY KEY,           -- SHA-256 du jeton (le jeton lui-même n'est jamais stocké)
    user_id                 TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at              TEXT NOT NULL,
    expires_at              TEXT NOT NULL
);

-- Journal d'audit chaîné : chaque ligne contient le haché de la précédente.
CREATE TABLE audit_log (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp               TEXT NOT NULL,
    user_id                 TEXT,
    action                  TEXT NOT NULL,
    target                  TEXT,
    result                  TEXT NOT NULL,
    ip                      TEXT,
    prev_hash               TEXT NOT NULL,
    row_hash                TEXT NOT NULL
);

CREATE INDEX idx_shares_file ON shares(file_id);
CREATE INDEX idx_shares_recipient ON shares(recipient_id);
CREATE INDEX idx_files_owner ON files(owner_id);
