"""User-facing command-line interface for Crypt-o-Money."""

from pathlib import Path

from core import ledger, transaction, wallet
from crypto_core import ecdsa_wallet
from storage import db


_session_keys = {}
_nonces = {}
_wallets = {}
_wallet_keys_dir = Path(__file__).resolve().parent.parent / "wallet_keys"
_wallet_keys_dir.mkdir(exist_ok=True)
_starting_balances = {
    "Alice": 1000.0,
    "Bob": 500.0,
    "Charlie": 750.0,
}


def _load_or_create_wallets() -> None:
    """Load the three demo wallets or create any that do not exist yet."""
    expected_accounts = {
        "Alice": "CMO-00001",
        "Bob": "CMO-00002",
        "Charlie": "CMO-00003",
    }

    for name, account_number in expected_accounts.items():
        orphaned_account = False
        found_wallet = wallet.get_wallet(account_number)
        key_path = _wallet_keys_dir / f"{account_number}.pem"
        if found_wallet is not None:
            try:
                private_key = ecdsa_wallet.deserialize_private_key(key_path.read_bytes())
                _session_keys[account_number] = private_key
            except FileNotFoundError:
                print(
                    f"Warning: no local key file found for {account_number}, "
                    "wallet unusable and skipped."
                )
                orphaned_account = True
                found_wallet = None

        if found_wallet is None:
            created_wallet = wallet.create_wallet(_starting_balances[name])
            new_account_number = created_wallet["account_number"]
            account_number = new_account_number
            private_key = created_wallet["private_key"]
            _session_keys[account_number] = private_key
            key_path = _wallet_keys_dir / f"{account_number}.pem"
            key_path.write_bytes(ecdsa_wallet.serialize_private_key(private_key))
            found_wallet = wallet.get_wallet(account_number)
            if orphaned_account:
                print(
                    f"Created new wallet {new_account_number} instead."
                )
        _wallets[name] = found_wallet
        _nonces.setdefault(account_number, 1)

    print("\nWallets ready:")
    for name in ("Alice", "Bob", "Charlie"):
        print(f"  {name}: {_wallets[name]['account_number']}")
    print("  (Private keys loaded from local wallet_keys/ files)")


def _refresh_wallet(name: str) -> dict:
    """Refresh and return one named wallet from the database."""
    account_number = _wallets[name]["account_number"]
    _wallets[name] = wallet.get_wallet(account_number)
    return _wallets[name]


def _wallet_label(account_number: str) -> str:
    """Return a readable wallet name and account-number label."""
    for name, selected_wallet in _wallets.items():
        if selected_wallet["account_number"] == account_number:
            return f"{name} ({account_number})"
    return f"Unknown ({account_number})"


def _wallet_choices(exclude: str | None = None) -> list[tuple[str, dict]]:
    """Return named wallets available for a numbered selection menu."""
    choices = []
    for name in ("Alice", "Bob", "Charlie"):
        if name != exclude:
            choices.append((name, _refresh_wallet(name)))
    return choices


def _select_wallet(prompt: str, exclude: str | None = None) -> tuple[str, dict] | None:
    """Display wallet choices and return the selected wallet, if valid."""
    choices = _wallet_choices(exclude)
    print(f"\n{prompt}")
    for index, (name, selected_wallet) in enumerate(choices, start=1):
        print(f"{index}. {name:<7} ({selected_wallet['account_number']})")

    try:
        choice = int(input("> ").strip())
        if choice < 1 or choice > len(choices):
            raise ValueError
    except ValueError:
        print("Invalid choice, try again")
        return None
    selected = choices[choice - 1]
    print(
        f"Selected: {selected[0]} ({selected[1]['account_number']}) | "
        f"Balance: {selected[1]['balance']:g}"
    )
    return selected


def _send_money() -> None:
    """Guide the user through signing and submitting a money transfer."""
    sender_choice = _select_wallet("Select sender:")
    if sender_choice is None:
        return
    sender_name, sender_wallet = sender_choice

    receiver_choice = _select_wallet("Select receiver:", exclude=sender_name)
    if receiver_choice is None:
        return
    receiver_name, receiver_wallet = receiver_choice

    try:
        amount = float(input("\nEnter amount: ").strip())
        nonce = _nonces[sender_wallet["account_number"]]
    except ValueError:
        print("Invalid choice, try again")
        return

    print(
        f"Confirm? Send {amount:g} from {sender_name} to {receiver_name} (y/n):"
    )
    if input("> ").strip().lower() != "y":
        print("Transaction cancelled.")
        return

    private_key = _session_keys.get(sender_wallet["account_number"])
    if private_key is None:
        print("[FAILED] Transaction rejected: private key unavailable this session")
        return

    signed_transaction = transaction.create_transaction(
        private_key,
        sender_wallet["account_number"],
        receiver_wallet["account_number"],
        amount,
        nonce,
    )
    result = ledger.submit_transaction(signed_transaction, private_key.public_key())
    if result["accepted"]:
        _nonces[sender_wallet["account_number"]] += 1
        new_sender_wallet = _refresh_wallet(sender_name)
        print(
            f"[SUCCESS] Transaction accepted. {sender_name} new balance: "
            f"{new_sender_wallet['balance']:g}"
        )
        print("Transaction details:")
        print(f"  From: {_wallet_label(sender_wallet['account_number'])}")
        print(f"  To: {_wallet_label(receiver_wallet['account_number'])}")
        print(f"  Amount: {signed_transaction['amount']:g}")
        print(f"  Nonce: {signed_transaction['nonce']}")
        print(f"  Signature: {signed_transaction['signature']}")
    else:
        print(f"[FAILED] Transaction rejected: {result['reason']}")


def _deposit_money() -> None:
    """Perform an unsigned administrative balance deposit."""
    selected = _select_wallet("Select wallet to deposit into:")
    if selected is None:
        return
    name, selected_wallet = selected

    try:
        amount = float(input("\nEnter deposit amount: ").strip())
        if amount <= 0:
            raise ValueError
    except ValueError:
        print("Invalid choice, try again")
        return

    print(f"Confirm? Deposit {amount:g} into {name}'s wallet (y/n):")
    if input("> ").strip().lower() != "y":
        print("Deposit cancelled.")
        return

    db.update_balance(selected_wallet["account_number"], amount)
    updated_wallet = _refresh_wallet(name)
    print(
        f"[SUCCESS] Deposited {amount:g} into {name}. New balance: "
        f"{updated_wallet['balance']:g}"
    )


def _check_balance() -> None:
    """Display the selected wallet's current balance."""
    selected = _select_wallet("Select wallet:")
    if selected is None:
        return
    name, selected_wallet = selected
    print(f"{name}'s balance: {selected_wallet['balance']:g}")


def _view_ledger() -> None:
    """Print ledger entries in a compact, readable format."""
    entries = ledger.get_ledger()
    if not entries:
        print("Ledger is empty.")
        return

    print("\nLedger:")
    for entry in entries:
        print(
            f"ID {entry['id']} | from={_wallet_label(entry['account_from'])} | "
            f"to={_wallet_label(entry['account_to'])} | amount={entry['amount']:g} | "
            f"timestamp={entry['timestamp']} | hash={entry['hash'][:16]}"
        )


def _validate_ledger() -> None:
    """Validate the ledger hash chain and print a clear result."""
    print("Validating ledger integrity...")
    result = ledger.validate_ledger()
    entries = ledger.get_ledger()
    print(f"Checking {result['total_entries']} entries...")

    for index, entry in enumerate(entries):
        if index < result["verified_entries"]:
            print(f"  Entry {entry['id']}: hash OK, chain link OK")
        elif entry["id"] == result["failed_entry_id"]:
            print(
                f"  Entry {entry['id']}: MISMATCH — "
                "hash does not match recomputed value"
            )
            break

    if result["valid"]:
        print(
            f"[SUCCESS] All {result['verified_entries']} entries verified. "
            "Ledger is intact."
        )
    else:
        print(
            f"[FAILED] Tampering detected at entry {result['failed_entry_id']}. "
            f"{result['verified_entries']} of {result['total_entries']} "
            "entries verified before failure."
        )


def main() -> None:
    """Initialize the database, prepare wallets, and run the main menu."""
    db.init_db()
    _load_or_create_wallets()

    while True:
        print("\n===== Crypt-o-Money =====")
        print("1. Send Money")
        print("2. Deposit Money")
        print("3. Check Balance")
        print("4. View Ledger")
        print("5. Validate Ledger Integrity")
        print("6. Exit")

        choice = input("Choose an option: ").strip()
        if choice == "1":
            _send_money()
        elif choice == "2":
            _deposit_money()
        elif choice == "3":
            _check_balance()
        elif choice == "4":
            _view_ledger()
        elif choice == "5":
            _validate_ledger()
        elif choice == "6":
            print("Goodbye.")
            break
        else:
            print("Invalid choice, try again")


if __name__ == "__main__":
    main()
