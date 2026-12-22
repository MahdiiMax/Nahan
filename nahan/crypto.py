import os

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from nahan.config import (
    ARGON2_HASH_LEN,
    ARGON2_MEMORY_KIB,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    GCM_TAG_LEN,
    NONCE_LEN,
)


class DecryptionError(Exception):
    """Raised when a payload cannot be decrypted or authenticated."""


def derive_key(master_password: bytes, salt: bytes, context: bytes) -> bytes:
    secret = context + b"\x00" + master_password
    return hash_secret_raw(
        secret=secret,
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_KIB,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LEN,
        type=Type.ID,
    )


def encrypt_payload(plaintext: bytes, key: bytes) -> bytes:
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_LEN)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ciphertext


def decrypt_payload(blob: bytes, key: bytes) -> bytes:
    if len(blob) < NONCE_LEN + GCM_TAG_LEN:
        raise DecryptionError("payload blob is too short")
    aesgcm = AESGCM(key)
    nonce = blob[:NONCE_LEN]
    ciphertext = blob[NONCE_LEN:]
    try:
        return aesgcm.decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise DecryptionError("wrong key or tampered data") from exc
