import hashlib
import struct

from nahan.config import (
    ENCRYPTED_HEADER_SIZE,
    FORMAT_VERSION,
    HEADER_SIZE,
    MAGIC,
    SALT_LEN,
)
from nahan.crypto import DecryptionError, decrypt_payload, encrypt_payload

_HEADER_FMT = ">5sBBBBI32sH"
_HEADER_KEYS = (
    "magic",
    "version",
    "share_index",
    "k",
    "n",
    "password_ciphertext_length",
    "password_ciphertext_checksum",
    "key_share_length",
)


class ContainerError(Exception):
    pass


def encode_header(fields: dict) -> bytes:
    return struct.pack(_HEADER_FMT, *(fields[key] for key in _HEADER_KEYS))


def decode_header(data: bytes) -> dict:
    if len(data) != HEADER_SIZE:
        raise ValueError("header must be exactly 47 bytes")
    return dict(zip(_HEADER_KEYS, struct.unpack(_HEADER_FMT, data), strict=True))


def pack(header_fields: dict, key_share: bytes, password_ciphertext: bytes,
         header_key: bytes, salt: bytes) -> bytes:
    if len(salt) != SALT_LEN:
        raise ValueError("salt must be exactly 16 bytes")
    fields = {
        "magic": MAGIC,
        "version": FORMAT_VERSION,
        "share_index": header_fields["share_index"],
        "k": header_fields["k"],
        "n": header_fields["n"],
        "password_ciphertext_length": len(password_ciphertext),
        "password_ciphertext_checksum": hashlib.sha256(password_ciphertext).digest(),
        "key_share_length": len(key_share),
    }
    encrypted_header = encrypt_payload(encode_header(fields), header_key)
    return salt + encrypted_header + key_share + password_ciphertext


def unpack(blob: bytes, header_key: bytes) -> dict:
    if len(blob) < SALT_LEN + ENCRYPTED_HEADER_SIZE:
        raise ContainerError("invalid container")
    salt = blob[:SALT_LEN]
    encrypted_header = blob[SALT_LEN: SALT_LEN + ENCRYPTED_HEADER_SIZE]
    try:
        fields = decode_header(decrypt_payload(encrypted_header, header_key))
    except (DecryptionError, ValueError):
        raise ContainerError("invalid container") from None

    body = blob[SALT_LEN + ENCRYPTED_HEADER_SIZE:]
    share_len = fields["key_share_length"]
    ciphertext_len = fields["password_ciphertext_length"]
    if len(body) != share_len + ciphertext_len:
        raise ContainerError("invalid container")
    key_share = body[:share_len]
    password_ciphertext = body[share_len:]
    if hashlib.sha256(password_ciphertext).digest() != fields["password_ciphertext_checksum"]:
        raise ContainerError("invalid container")
    return {**fields, "salt": salt, "key_share": key_share,
            "password_ciphertext": password_ciphertext}
