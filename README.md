# Crypt-o-Money

Python cryptocurrency demo featuring ECDSA-signed transactions, a chained
SQLite ledger, and AES-GCM/RSA hybrid encryption.

Run from the project root:

```bash
python -m interface.cli
```

Private keys are stored locally in `wallet_keys/`; the database stores public
keys and ledger data.
