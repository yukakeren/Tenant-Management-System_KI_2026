import base64
import os

import pytest

from app.crypto import asym
from app.crypto.base import IntegrityError


@pytest.fixture(scope="module")
def pair():
    return asym.generate_keypair()


@pytest.fixture(scope="module")
def other_pair():
    return asym.generate_keypair()


def test_round_trip(pair):
    priv, pub = pair
    k = os.urandom(32)
    token = asym.encrypt_key(pub, k)
    assert k not in base64.b64decode(token)
    assert asym.decrypt_key(priv, token) == k


def test_pem_shapes_and_size(pair):
    priv, pub = pair
    assert priv.startswith("-----BEGIN RSA PRIVATE KEY-----")
    assert pub.startswith("-----BEGIN PUBLIC KEY-----")
    assert len(base64.b64decode(asym.encrypt_key(pub, b"k" * 32))) == 256  # RSA-2048


def test_oaep_is_randomized(pair):
    _, pub = pair
    assert asym.encrypt_key(pub, b"k" * 32) != asym.encrypt_key(pub, b"k" * 32)


def test_line_wrapped_token_still_opens(pair):
    priv, pub = pair
    token = asym.encrypt_key(pub, b"k" * 32)
    wrapped = "\n".join(token[i:i + 40] for i in range(0, len(token), 40))
    assert asym.decrypt_key(priv, wrapped) == b"k" * 32


def _flip(token: str) -> str:
    raw = bytearray(base64.b64decode(token))
    raw[10] ^= 1
    return base64.b64encode(bytes(raw)).decode()


@pytest.mark.parametrize("case", ["wrong_key", "tampered", "not_base64", "truncated",
                                  "public_as_private", "garbage_pem", "empty"])
def test_every_failure_is_integrity_error(pair, other_pair, case):
    priv, pub = pair
    token = asym.encrypt_key(pub, b"k" * 32)
    key, text = {
        "wrong_key": (other_pair[0], token),
        "tampered": (priv, _flip(token)),
        "not_base64": (priv, "not base64 at all!!"),
        "truncated": (priv, token[:40]),
        "public_as_private": (pub, token),
        "garbage_pem": ("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----", token),
        "empty": (priv, ""),
    }[case]
    with pytest.raises(IntegrityError) as e:
        asym.decrypt_key(key, text)
    assert str(e.value) == "integrity check failed"  # never says why
