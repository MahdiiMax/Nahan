from nahan.crypto import derive_key


def test_derive_key_returns_32_bytes():
    key = derive_key(b"master", b"salt-16-bytes!!!", b"ctx")
    assert isinstance(key, bytes)
    assert len(key) == 32


def test_derive_key_is_deterministic():
    args = (b"master", b"salt-16-bytes!!!", b"ctx")
    assert derive_key(*args) == derive_key(*args)


def test_derive_key_changes_with_context():
    salt = b"salt-16-bytes!!!"
    password = b"master"
    assert derive_key(password, salt, b"header") != derive_key(
        password, salt, b"payload")


def test_derive_key_changes_with_salt():
    password = b"master"
    context = b"ctx"
    assert derive_key(password, b"salt-16-bytes!!!", context) != derive_key(
        password, b"other-16-bytes!!", context)


def test_derive_key_changes_with_password():
    salt = b"salt-16-bytes!!!"
    context = b"ctx"
    assert derive_key(b"master-a", salt,
                      context) != derive_key(b"master-b", salt, context)
