# Nahan container format (grows with the code)

Only add a section once its code exists and its tests pass.

## Key derivation

key = Argon2id(context || 0x00 || password, salt=salt, hash_len=32)

Cost parameters live in `nahan/config.py`.

## Payload blob

nonce(12) || ciphertext(variable) || tag(16)

- AES-GCM, fresh random nonce on every encryption.
- Nonce is stored in plaintext in front; `cryptography` appends the tag.
- Same plaintext twice -> different blobs; both decrypt correctly.
- Wrong key or any 1-byte change -> `DecryptionError`.

## Shamir share

`split_key(key, n, k)` uses `shamir-mnemonic` with one group `(k, n)` and an
empty passphrase.

Each share stored in a container is the **full 33-word SLIP-39 mnemonic**,
UTF-8 encoded (~226-242 bytes), tagged with index `1..n` (the library's
`0..n-1` index is shifted by +1).

Do not store `Share.value` alone: it is only the GF(256) share of the
encrypted master secret (EMS), without the parameters `combine_mnemonics`
needs to reconstruct it.

## Header (47 bytes plaintext)

Serialized big-endian as `>5sBBBBI32sH`:

| Field | Size |
| --- | --- |
| magic `NAHAN` | 5 |
| version `1` | 1 |
| share index `1..n` | 1 |
| threshold `k` | 1 |
| total `n` | 1 |
| password ciphertext length | 4 |
| SHA-256 of password ciphertext | 32 |
| key-share length | 2 |
| **Total** | **47** |

## Container

`salt(16) || encrypted_header(75) || wrapped_key_share(variable) || password_ciphertext(variable)`

- `salt` is random per record, plaintext, and identical across all `n` images.
- `wrapped_key_share` is a Shamir share of `K_wrapped = K XOR payload_key`,
  not of raw `K`.
- `password_ciphertext` is encrypted under `K`; its SHA-256 lives inside
  the encrypted header.
- Without `header_key`, the whole container is indistinguishable from
  random bytes, including the fact that it is a Nahan file at all.

## Internal test file layout

salt(16) || payload_blob

- Used only by `_encrypt-test` / `_decrypt-test`.
- The first 16 bytes are the salt; the rest goes to `decrypt_payload`.
- This is NOT the final container.