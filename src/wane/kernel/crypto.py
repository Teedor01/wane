import hashlib
import os
import stat
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import canonical_bytes


def _domain(context: str) -> bytes:
    return b"wane/" + context.encode("utf-8") + b"\x00"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_obj(obj) -> str:
    return sha256_hex(canonical_bytes(obj))


def domain_hash(context: str, data: bytes) -> str:
    return sha256_hex(_domain(context) + data)


def key_id(public_bytes: bytes) -> str:
    return "k_" + sha256_hex(public_bytes)[:24]


class SigningKey:
    def __init__(self, sk: Ed25519PrivateKey):
        self._sk = sk

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private_bytes(cls, raw: bytes) -> "SigningKey":
        return cls(Ed25519PrivateKey.from_private_bytes(raw))

    def private_bytes(self) -> bytes:
        return self._sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())

    def public_bytes(self) -> bytes:
        return self._sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    @property
    def key_id(self) -> str:
        return key_id(self.public_bytes())

    def sign(self, context: str, message: bytes) -> str:
        return self._sk.sign(_domain(context) + message).hex()

    def save(self, path) -> None:
        p = Path(path)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(self.private_bytes().hex())
        os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)

    @classmethod
    def load(cls, path) -> "SigningKey":
        return cls.from_private_bytes(bytes.fromhex(Path(path).read_text().strip()))


def verify_signature(public_bytes, context: str, message: bytes, signature_hex) -> bool:
    """True only for a valid signature. Never raises on malformed input."""
    try:
        if not isinstance(signature_hex, str) or len(signature_hex) != 128:
            return False
        Ed25519PublicKey.from_public_bytes(bytes(public_bytes)).verify(bytes.fromhex(signature_hex), _domain(context) + message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
