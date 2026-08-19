**Crypt-o-Money**

A Python-based cryptocurrency demo focused on secure transactions and a tamper-evident ledger.

Features
- ECDSA — wallet keys & transaction signatures
- SHA-256 — hashing & ledger integrity
- AES-GCM + RSA-OAEP — secure encryption
- SQLite — wallet & ledger storage
- Nonce validation — replay protection
- Hash-chained ledger — tamper detection

Run
From the project root:
      python -m interface.cli

Private keys are stored locally in wallet_keys/.
The database stores public keys and ledger data.
