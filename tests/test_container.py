import hashlib
import struct

import pytest

from nahan.config import DEFAULT_K, DEFAULT_N, FORMAT_VERSION, HEADER_SIZE, MAGIC
from nahan.container import decode_header, encode_header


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
