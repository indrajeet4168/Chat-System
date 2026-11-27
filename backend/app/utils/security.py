import base64
import hashlib
import hmac
import re
import secrets
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError

ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)

COMMON_PASSWORDS = {
    "password1234",
    "123456789012",
    "qwertyuiop12",
    "letmein12345",
    "admin1234567",
    "welcome12345",
    "securechat12",
    "password123!",
    "iloveyou1234",
    "changeme1234",
}

FORBIDDEN_KEY_FIELDS = {
    "private_key",
    "privateKey",
    "identity_private_key",
    "ephemeral_private_key",
    "shared_secret",
    "sharedSecret",
    "session_key",
    "sessionKey",
    "aes_key",
    "aesKey",
    "hkdf_key",
    "hkdfKey",
    "file_key",
    "fileKey",
    "plaintext",
}


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return ph.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def validate_password_policy(password: str) -> tuple[bool, str | None]:
    if not isinstance(password, str) or len(password) < 12:
        return False, "Password must be at least 12 characters long."
    if len(password) > 128:
        return False, "Password must be 128 characters or fewer."
    if password.lower() in COMMON_PASSWORDS:
        return False, "Password is too common. Please choose a stronger passphrase."
    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", password))
    classes = sum([has_upper, has_lower, has_digit, has_symbol])
    if classes < 3:
        return False, "Password must include at least 3 of: uppercase, lowercase, digits, symbols."
    return True, None


def b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def compute_key_fingerprint(public_key_b64url: str) -> str:
    raw = b64url_decode(public_key_b64url)
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 bytes.")
    return hashlib.sha256(raw).hexdigest().upper()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_token(n_bytes: int = 32) -> str:
    return secrets.token_urlsafe(n_bytes)


def truncate_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    if ":" in ip:
        parts = ip.split(":")
        return ":".join(parts[:4]) + "::"
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3]) + ".0"
    return ip


def contains_forbidden_key_fields(payload) -> str | None:
    """Recursively check if a JSON payload contains any forbidden secret/plaintext field names."""
    if isinstance(payload, dict):
        for k, v in payload.items():
            if k in FORBIDDEN_KEY_FIELDS:
                return k
            found = contains_forbidden_key_fields(v)
            if found:
                return found
    elif isinstance(payload, list):
        for item in payload:
            found = contains_forbidden_key_fields(item)
            if found:
                return found
    return None


def constant_time_compare(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
