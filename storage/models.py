"""SQLite schema definitions for Crypt-o-Money.

This project intentionally uses raw ``sqlite3`` rather than an ORM.  The
constants below keep the table definitions in one place for ``storage.db``.
"""

WALLETS_TABLE = """
CREATE TABLE IF NOT EXISTS wallets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_number TEXT UNIQUE,
    wallet_address TEXT NOT NULL,
    public_key TEXT NOT NULL,
    rsa_public_key TEXT,
    balance REAL NOT NULL DEFAULT 0
)
"""

LEDGER_TABLE = """
CREATE TABLE IF NOT EXISTS ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_from TEXT NOT NULL,
    account_to TEXT NOT NULL,
    amount REAL NOT NULL,
    nonce INTEGER NOT NULL,
    signature TEXT NOT NULL,
    prev_hash TEXT,
    hash TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    encrypted_payload TEXT,
    encrypted_aes_key TEXT
)
"""

USED_SIGNATURES_TABLE = """
CREATE TABLE IF NOT EXISTS used_signatures (
    signature TEXT PRIMARY KEY
)
"""

SCHEMA = (WALLETS_TABLE, LEDGER_TABLE, USED_SIGNATURES_TABLE)
