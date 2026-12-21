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

## Internal test file layout

salt(16) || payload_blob

- Used only by `_encrypt-test` / `_decrypt-test`.
- The first 16 bytes are the salt; the rest goes to `decrypt_payload`.
- This is NOT the final container.