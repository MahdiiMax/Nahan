import pytest

from nahan.crypto import (
    DecryptionError,
    decrypt_payload,
    derive_key,
    encrypt_payload,
)


def test_derive_key_returns_32_bytes():
    key = derive_key(b"master", b"salt-16-bytes!!!", b"ctx")
    assert isinstance(key, bytes)
    assert len(key) == 32


def test_derive_key_is_deterministic():
    args = (b"master", b"salt-16-bytes!!!", b"ctx")
    assert derive_key(*args) == derive_key(*args)


def test_derive_key_changes_with_context():
    salt = b"salt-16-bytes!!!"
    password = b"master"
    assert derive_key(password, salt, b"header") != derive_key(
        password, salt, b"payload")


def test_derive_key_changes_with_salt():
    password = b"master"
    context = b"ctx"
    assert derive_key(password, b"salt-16-bytes!!!", context) != derive_key(
        password, b"other-16-bytes!!", context)


def test_derive_key_changes_with_password():
    salt = b"salt-16-bytes!!!"
    context = b"ctx"
    assert derive_key(b"master-a", salt,
                      context) != derive_key(b"master-b", salt, context)


def _key():
    return derive_key(b"master", b"salt-16-bytes!!!", b"payload")


def test_encrypt_decrypt_round_trip():
    key = _key()
    plaintext = b"site@example.com"
    assert decrypt_payload(encrypt_payload(plaintext, key), key) == plaintext


def test_wrong_key_fails():
    key = _key()
    blob = encrypt_payload(b"secret", key)
    wrong_key = derive_key(b"wrong", b"salt-16-bytes!!!", b"payload")
    with pytest.raises(DecryptionError):
        decrypt_payload(blob, wrong_key)


def test_tampered_blob_fails():
    key = _key()
    blob = bytearray(encrypt_payload(b"secret", key))
    blob[-1] ^= 0x01
    with pytest.raises(DecryptionError):
        decrypt_payload(bytes(blob), key)


def test_fresh_nonce_each_time():
    key = _key()
    plaintext = b"same text"
    blob1 = encrypt_payload(plaintext, key)
    blob2 = encrypt_payload(plaintext, key)
    assert blob1 != blob2
    assert decrypt_payload(blob1, key) == plaintext
    assert decrypt_payload(blob2, key) == plaintext
