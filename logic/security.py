import hashlib
import hmac

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# Argon2 hasher with secure defaults
_password_hasher = PasswordHasher()

# Legacy scrypt parameters for hashes created before the Argon2 migration.
# Format: "scrypt$<salt-hex>$<hash-hex>"
_LEGACY_SCRYPT_N = 16384
_LEGACY_SCRYPT_R = 8
_LEGACY_SCRYPT_P = 1
_LEGACY_SCRYPT_MAXMEM = 32 * 1024 * 1024


def hash_auth_key(auth_key: str) -> str:
    """Hash authentication key using Argon2id."""
    return _password_hasher.hash(auth_key)


def needs_rehash(stored_hash: str | None) -> bool:
    """True when the stored hash uses the legacy scrypt scheme and should be upgraded."""
    return bool(stored_hash) and stored_hash.startswith("scrypt$")


def verify_auth_key(stored_hash: str | None, candidate_key: str) -> bool:
    """Verify authentication key against stored hash. Returns True if valid."""
    if not stored_hash:
        return False

    if stored_hash.startswith("scrypt$"):
        return _verify_legacy_scrypt(stored_hash, candidate_key)

    try:
        return _password_hasher.verify(stored_hash, candidate_key)
    except (VerifyMismatchError, ValueError):
        return False


def _verify_legacy_scrypt(stored_hash: str, candidate_key: str) -> bool:
    """Verify hashes created before the Argon2 migration (removed once migrated)."""
    try:
        _, salt_hex, expected_hex = stored_hash.split("$")
        derived = hashlib.scrypt(
            candidate_key.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=_LEGACY_SCRYPT_N,
            r=_LEGACY_SCRYPT_R,
            p=_LEGACY_SCRYPT_P,
            maxmem=_LEGACY_SCRYPT_MAXMEM,
        )
        return hmac.compare_digest(derived.hex(), expected_hex)
    except (ValueError, TypeError):
        return False


def get_dummy_salt(username: str, secret_key: str) -> str:
    return hmac.new(
        secret_key.encode("utf-8"),
        username.lower().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def as_text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""
