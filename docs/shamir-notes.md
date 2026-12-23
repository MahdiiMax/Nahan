# Shamir's Secret Sharing — why k−1 shares reveal nothing

## The construction

Shamir's scheme turns a secret into `n` shares so that any `k` of them recover
the secret, while `k−1` of them reveal nothing about it.

The idea is to hide the secret as the value of a random polynomial at zero.
Working over the finite field GF(256), whose elements are single bytes, we choose

    f(x) = S + a₁x + a₂x² + ... + a_{k−1}x^{k−1}

where `S` is the secret (32 bytes here, treated as 32 field elements) and
`a₁ … a_{k−1}` are fresh random bytes. Since `S = f(0)`, the secret is simply
the polynomial's y-intercept. Share number `i` is the point `(i, f(i))` for
`i = 1..n`; the indices are public, and each participant receives only its
own y value.

With the project's defaults `n = 10` and `k = 8`, the polynomial has degree 7:
one constant term holding the secret plus seven random coefficients. We
evaluate it at ten points `(1, f(1)) … (10, f(10))` and put one share in each
image.

## Why any k shares are enough

A polynomial of degree `k−1` has exactly `k` coefficients, hence `k` degrees
of freedom. Every distinct share `(i, f(i))` gives one linear equation in
those coefficients. `k` distinct points therefore give `k` independent
equations, which determine one and only one polynomial of degree `k−1`.
Evaluating that polynomial at `x = 0` yields `S`.

This is what `combine_shares` does via `shamir-mnemonic`'s `combine_mnemonics`,
using Lagrange interpolation. Because the equations do not depend on the
order of the points, neither the order of the shares nor *which* `k` of the
`n` shares you hold matters. `test_any_k_shares_in_any_order_recover_key`
verifies this with five random 8-of-10 subsets.

## Why k−1 shares reveal ZERO information

Suppose an attacker obtains only 7 of the 10 shares in our `(10, 8)` setup.
Those 7 points impose 7 equations on the 8 unknown coefficients, leaving one
coefficient completely free. In our degree-7 polynomial, `a₇` can be anything.

The important part is that this free coefficient can compensate for *any*
candidate secret. Pick any value `s` you like for `S`; there is then exactly
one value of `a₇` that makes the polynomial pass through the 7 known points
while also satisfying `f(0) = s`. So after seeing 7 shares, every possible
32-byte secret is still equally likely. The attacker has learned nothing
about `S` beyond what they already knew before seeing any shares.

This is stronger than ordinary computational hardness. It is
information-theoretic secrecy: the shares give no information about the
secret at all, regardless of how much computing power the attacker has.
Guessing is not merely slow; it is no better than guessing without the
shares.

| shares seen | equations | free coefficient | what is known about S |
| --- | --- | --- | --- |
| 7 (= k−1) | 7 | 1 | nothing; every S fits some polynomial |
| 8 (= k) | 8 | 0 | S is uniquely determined |

`test_k_minus_one_shares_fail` checks the practical consequence: with only
7 shares, `combine_mnemonics` refuses to return a secret and raises
`MnemonicError`, instead of silently producing a plausible-looking wrong
answer.

## Why GF(256) rather than ordinary integers

Doing the arithmetic in a finite field matters for both correctness and
security. Every intermediate result stays a single byte, so shares are
exactly the same length as the secret and leak nothing through their size or
sign. There is no rounding or overflow, and the linear-algebra argument
above is exact: each candidate secret really is equally likely, not
approximately so.

## How this project uses it

`shamir-mnemonic` implements SLIP-39, which first encrypts the master secret
into an encrypted master secret (EMS) using an empty passphrase, splits that
with Shamir over GF(256), then encodes each share as a 33-word mnemonic with
an RS1024 checksum. That checksum is useful in practice: a damaged or
mistyped share is detected as an error rather than silently reconstructing
a wrong secret.

`split_key` returns `(index, mnemonic.encode("utf-8"))`, keeping the full
self-describing mnemonic rather than the bare `Share.value`. The bare value
is only the GF(256) share of the EMS and lacks the shared parameters that
`combine_mnemonics` needs to reconstruct the original secret.
