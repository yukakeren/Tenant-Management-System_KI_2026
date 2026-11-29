"""RSA-2048 OAEP (SHA-256) for distributing a grant key K to the requesting admin.

The tenant's side encrypts K with the admin's public key; the result is base64 text the tenant
sends over WhatsApp or email. Only the admin's private key, which the server never stores,
turns it back into K.
"""
import base64
import binascii

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

from app.crypto.base import IntegrityError

KEY_BITS = 2048


def _oaep(key: RSA.RsaKey):
    return PKCS1_OAEP.new(key, hashAlgo=SHA256)


def generate_keypair() -> tuple[str, str]:
    """Return (private_pem, public_pem). The caller must not store the private key."""
    key = RSA.generate(KEY_BITS)
    return key.export_key().decode(), key.public_key().export_key().decode()


def encrypt_key(public_pem: str, key: bytes) -> str:
    """Encrypt K with a public key. Raises ValueError if the PEM is not an RSA public key."""
    return base64.b64encode(_oaep(RSA.import_key(public_pem)).encrypt(key)).decode()


def decrypt_key(private_pem: str | bytes, token: str) -> bytes:
    """Any failure (bad base64, bad PEM, public key given, wrong key, tampered text) raises
    IntegrityError, so the response never says which one it was."""
    try:
        rsa = RSA.import_key(private_pem)
        if not rsa.has_private():
            raise ValueError
        ct = base64.b64decode("".join(token.split()), validate=True)  # tolerate WA line wraps
        return _oaep(rsa).decrypt(ct)
    except (ValueError, TypeError, IndexError, binascii.Error):
        raise IntegrityError() from None
