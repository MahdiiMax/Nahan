import hashlib
import os
import struct

import pytest

from nahan.config import (
    CONTEXT_HEADER,
    DEFAULT_K,
    DEFAULT_N,
    ENCRYPTED_HEADER_SIZE,
    FORMAT_VERSION,
    HEADER_SIZE,
    MAGIC,
    SALT_LEN,
)
from nahan.container import ContainerError, decode_header, encode_header, pack, unpack
from nahan.crypto import derive_key


def _fields(share_index=1):
    password_ct = b"encrypted-password-bytes"
    return {
        "magic": MAGIC,
        "version": FORMAT_VERSION,
        "share_index": share_index,
        "k": DEFAULT_K,
        "n": DEFAULT_N,
        "password_ciphertext_length": len(password_ct),
        "password_ciphertext_checksum": hashlib.sha256(password_ct).digest(),
        "key_share_length": 236,
    }


def test_header_is_exactly_47_bytes():
    assert struct.calcsize(">5sBBBBI32sH") == 47
    assert len(encode_header(_fields())) == HEADER_SIZE == 47


@pytest.mark.parametrize("share_index", range(1, DEFAULT_N + 1))
def test_header_round_trip(share_index):
    fields = _fields(share_index)
    assert decode_header(encode_header(fields)) == fields


def test_decode_header_rejects_wrong_size():
    with pytest.raises(ValueError):
        decode_header(b"too short")


def _sample():
    salt = bytes(range(SALT_LEN))
    header_key = derive_key(b"master-password", salt, CONTEXT_HEADER)
    key_share = b"shamir-share-bytes" * 12
    password_ciphertext = b"encrypted-password-ciphertext"
    blob = pack(
        {"share_index": 3, "k": DEFAULT_K, "n": DEFAULT_N},
        key_share,
        password_ciphertext,
        header_key,
        salt,
    )
    return blob, header_key, salt, key_share, password_ciphertext


def test_pack_unpack_round_trip():
    blob, header_key, salt, key_share, password_ciphertext = _sample()
    assert unpack(blob, header_key) == {
        "magic": MAGIC,
        "version": FORMAT_VERSION,
        "share_index": 3,
        "k": DEFAULT_K,
        "n": DEFAULT_N,
        "password_ciphertext_length": len(password_ciphertext),
        "password_ciphertext_checksum": hashlib.sha256(password_ciphertext).digest(),
        "key_share_length": len(key_share),
        "salt": salt,
        "key_share": key_share,
        "password_ciphertext": password_ciphertext,
    }
    assert len(blob) == SALT_LEN + ENCRYPTED_HEADER_SIZE + \
        len(key_share) + len(password_ciphertext)
    assert blob[:SALT_LEN] == salt


def test_wrong_key_and_non_container_fail_identically():
    blob, header_key, _, _, _ = _sample()
    with pytest.raises(ContainerError) as wrong_key:
        unpack(blob, bytes(32))
    with pytest.raises(ContainerError) as not_container:
        unpack(os.urandom(len(blob)), header_key)
    assert type(wrong_key.value) is type(not_container.value)
    assert str(wrong_key.value) == str(
        not_container.value) == "invalid container"


def test_truncated_or_corrupted_blob_fails_cleanly():
    blob, header_key, _, _, _ = _sample()
    with pytest.raises(ContainerError, match="invalid container"):
        unpack(blob[:-1], header_key)

    corrupted_header = bytearray(blob)
    corrupted_header[SALT_LEN] ^= 0x01
    with pytest.raises(ContainerError, match="invalid container"):
        unpack(bytes(corrupted_header), header_key)

    corrupted_ciphertext = bytearray(blob)
    corrupted_ciphertext[-1] ^= 0x01
    with pytest.raises(ContainerError, match="invalid container"):
        unpack(bytes(corrupted_ciphertext), header_key)
