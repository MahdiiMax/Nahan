import random

import pytest
from shamir_mnemonic import MnemonicError

from nahan.config import DEFAULT_K, DEFAULT_N
from nahan.sharing import combine_shares, split_key


def test_split_returns_tagged_shares():
    key = bytes(range(32))
    shares = split_key(key, DEFAULT_N, DEFAULT_K)
    assert len(shares) == DEFAULT_N
    assert [index for index, _ in shares] == list(range(1, DEFAULT_N + 1))
    assert all(isinstance(blob, bytes) for _, blob in shares)


def test_any_k_shares_in_any_order_recover_key():
    key = bytes(range(32))
    shares = split_key(key, DEFAULT_N, DEFAULT_K)
    for _ in range(5):
        subset = random.sample(shares, DEFAULT_K)
        assert combine_shares(subset) == key


def test_k_minus_one_shares_fail():
    key = bytes(range(32))
    shares = split_key(key, DEFAULT_N, DEFAULT_K)
    subset = random.sample(shares, DEFAULT_K - 1)
    with pytest.raises(MnemonicError):
        combine_shares(subset)
