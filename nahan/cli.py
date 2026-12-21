import argparse
import os
from pathlib import Path

from nahan.config import CONTEXT_PAYLOAD, SALT_LEN
from nahan.crypto import DecryptionError, decrypt_payload, derive_key, encrypt_payload


def _derive(password: str, salt: bytes) -> bytes:
    return derive_key(password.encode("utf-8"), salt, CONTEXT_PAYLOAD)


def _encrypt(input_path: Path, output_path: Path, password: str) -> None:
    salt = os.urandom(SALT_LEN)
    plaintext = input_path.read_bytes()
    key = _derive(password, salt)
    output_path.write_bytes(salt + encrypt_payload(plaintext, key))


def _decrypt(input_path: Path, output_path: Path, password: str) -> None:
    blob = input_path.read_bytes()
    salt = blob[:SALT_LEN]
    key = _derive(password, salt)
    try:
        plaintext = decrypt_payload(blob[SALT_LEN:], key)
    except DecryptionError as exc:
        raise SystemExit(f"error: {exc}") from exc
    output_path.write_bytes(plaintext)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="nahan")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("_encrypt-test", "_decrypt-test"):
        cmd = sub.add_parser(name)
        cmd.add_argument("input")
        cmd.add_argument("--password", required=True)
        cmd.add_argument("-o", "--output", required=True)

    args = parser.parse_args(argv)

    if args.command == "_encrypt-test":
        _encrypt(Path(args.input), Path(args.output), args.password)
    else:
        _decrypt(Path(args.input), Path(args.output), args.password)
