from shamir_mnemonic import combine_mnemonics, decode_mnemonics, generate_mnemonics


def split_key(key: bytes, n: int, k: int) -> list[tuple[int, bytes]]:
    groups = generate_mnemonics(1, [(k, n)], key)
    result = []
    for mnemonic in groups[0]:
        share = next(iter(decode_mnemonics([mnemonic])[0].shares))
        result.append((share.index + 1, mnemonic.encode("utf-8")))
    return result


def combine_shares(shares: list[tuple[int, bytes]]) -> bytes:
    return combine_mnemonics(blob.decode("utf-8") for _, blob in shares)
