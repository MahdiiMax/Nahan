import struct

from nahan.config import HEADER_SIZE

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


def encode_header(fields: dict) -> bytes:
    return struct.pack(_HEADER_FMT, *(fields[key] for key in _HEADER_KEYS))


def decode_header(data: bytes) -> dict:
    if len(data) != HEADER_SIZE:
        raise ValueError("header must be exactly 47 bytes")
    return dict(zip(_HEADER_KEYS, struct.unpack(_HEADER_FMT, data), strict=True))
