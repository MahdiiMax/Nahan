import os
from pathlib import Path

from nahan.carrier import embed, extract
from nahan.config import (
    ARGON2_HASH_LEN,
    CONTEXT_HEADER,
    CONTEXT_PAYLOAD,
    DEFAULT_K,
    DEFAULT_N,
    FORMAT_VERSION,
    MAGIC,
    SALT_LEN,
)
from nahan.container import ContainerError, pack, unpack
from nahan.crypto import decrypt_payload, derive_key, encrypt_payload
from nahan.sharing import combine_shares, split_key


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def create_record(
    password: bytes,
    master_password: bytes,
    cover_image_paths: list[Path],
    output_dir: Path,
    n: int = DEFAULT_N,
    k: int = DEFAULT_K,
) -> list[Path]:
    if not (1 <= k <= n <= 16):
        raise ValueError("n and k must satisfy 1 <= k <= n <= 16")
    if len(cover_image_paths) < n:
        raise ValueError("not enough cover images")

    salt = os.urandom(SALT_LEN)
    header_key = derive_key(master_password, salt, CONTEXT_HEADER)
    payload_key = derive_key(master_password, salt, CONTEXT_PAYLOAD)
    key = os.urandom(ARGON2_HASH_LEN)
    password_ciphertext = encrypt_payload(password, key)
    k_wrapped = _xor_bytes(key, payload_key)
    shares = split_key(k_wrapped, n, k)

    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for (share_index, key_share), cover_image_path in zip(shares, cover_image_paths):
        container = pack(
            {"share_index": share_index, "k": k, "n": n},
            key_share,
            password_ciphertext,
            header_key,
            salt,
        )
        output_path = output_dir / f"{share_index}.png"
        embed(container, cover_image_path, output_path)
        written.append(output_path)
    return written


def _try_recover(
    salt: bytes,
    k: int,
    members: dict[int, dict],
    master_password: bytes,
) -> bytes | None:
    chosen = [members[index] for index in sorted(members)[:k]]
    shares = [(item["share_index"], item["key_share"]) for item in chosen]
    password_ciphertext = chosen[0]["password_ciphertext"]
    try:
        k_wrapped = combine_shares(shares)
        payload_key = derive_key(master_password, salt, CONTEXT_PAYLOAD)
        key = _xor_bytes(k_wrapped, payload_key)
        return decrypt_payload(password_ciphertext, key)
    except Exception:
        return None


def reconstruct_record(image_paths: list[Path], master_password: bytes) -> bytes:
    header_keys: dict[bytes, bytes] = {}
    groups: dict[tuple[bytes, int, int], dict[int, dict]] = {}

    for image_path in image_paths:
        try:
            blob = extract(image_path)
            if len(blob) < SALT_LEN:
                continue
            salt = blob[:SALT_LEN]
            if salt not in header_keys:
                header_keys[salt] = derive_key(
                    master_password, salt, CONTEXT_HEADER)
            fields = unpack(blob, header_keys[salt])
        except Exception:
            continue

        if (
            fields["magic"] != MAGIC
            or fields["version"] != FORMAT_VERSION
            or not (1 <= fields["k"] <= fields["n"] <= 16)
        ):
            continue

        group_key = (salt, fields["k"], fields["n"])
        members = groups.setdefault(group_key, {})
        members.setdefault(fields["share_index"], fields)

        if len(members) >= fields["k"]:
            password = _try_recover(
                salt, fields["k"], members, master_password)
            if password is not None:
                return password

    raise ContainerError("invalid container") from None
