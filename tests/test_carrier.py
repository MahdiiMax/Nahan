from pathlib import Path

import pytest
from PIL import Image

from nahan.carrier import CapacityError, embed, extract


def _make_cover(path: Path, size=(20, 20), color=(120, 80, 200)) -> Path:
    Image.new("RGB", size, color=color).save(path, format="PNG")
    return path


def test_embed_extract_round_trip(tmp_path):
    cover = _make_cover(tmp_path / "cover.png", size=(100, 100))
    carrier = tmp_path / "carrier.png"
    for payload in (b"", b"a", b"hello world", bytes(range(256)), b"x" * 500):
        embed(payload, cover, carrier)
        assert extract(carrier) == payload


def test_embed_extract_survives_disk_round_trip(tmp_path):
    cover = _make_cover(tmp_path / "cover.png", size=(60, 60))
    carrier = tmp_path / "carrier.png"
    payload = bytes(range(256)) * 2
    embed(payload, cover, carrier)

    reloaded = tmp_path / "reloaded.png"
    with Image.open(carrier) as image:
        image.save(reloaded, format="PNG")
    assert extract(reloaded) == payload


def test_embed_rejects_payload_that_does_not_fit(tmp_path):
    cover = _make_cover(tmp_path / "tiny.png", size=(4, 3))
    with pytest.raises(CapacityError):
        embed(b"this payload is too large", cover, tmp_path / "out.png")
    assert not (tmp_path / "out.png").exists()


def test_embed_rejects_one_byte_over_capacity(tmp_path):
    cover = _make_cover(tmp_path / "exact.png", size=(4, 3))
    with pytest.raises(CapacityError):
        embed(b"a", cover, tmp_path / "out.png")
    assert not (tmp_path / "out.png").exists()


def test_embed_accepts_exact_capacity(tmp_path):
    cover = _make_cover(tmp_path / "exact.png", size=(4, 3))
    carrier = tmp_path / "carrier.png"
    embed(b"", cover, carrier)
    assert extract(carrier) == b""


def test_extract_rejects_too_small_image(tmp_path):
    tiny = _make_cover(tmp_path / "tiny.png", size=(1, 1))
    with pytest.raises(CapacityError):
        extract(tiny)
