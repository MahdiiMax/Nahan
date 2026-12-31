import random
from pathlib import Path

import pytest
from PIL import Image

from nahan.carrier import embed
from nahan.container import ContainerError
from nahan.record import create_record, reconstruct_record

MASTER_PASSWORD = b"correct horse battery staple"
PASSWORD = b"my-secret-site-password"


def _make_covers(directory: Path, count: int, size=(100, 100)) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    covers = []
    for i in range(count):
        path = directory / f"cover_{i}.png"
        color = ((30 * i) % 256, (70 * i + 40) % 256, (110 * i + 90) % 256)
        Image.new("RGB", size, color=color).save(path, format="PNG")
        covers.append(path)
    return covers


def test_create_and_reconstruct_round_trip(tmp_path):
    covers = _make_covers(tmp_path / "covers", 10)
    images = create_record(PASSWORD, MASTER_PASSWORD,
                           covers, tmp_path / "out", n=10, k=8)

    assert len(images) == 10
    assert all(path.exists() for path in images)

    rng = random.Random(1234)
    for _ in range(5):
        subset = rng.sample(images, 8)
        rng.shuffle(subset)
        assert reconstruct_record(subset, MASTER_PASSWORD) == PASSWORD


def test_fewer_than_k_images_fails_generically(tmp_path):
    covers = _make_covers(tmp_path / "covers", 10)
    images = create_record(PASSWORD, MASTER_PASSWORD,
                           covers, tmp_path / "out", n=10, k=8)

    with pytest.raises(ContainerError) as exc_info:
        reconstruct_record(images[:7], MASTER_PASSWORD)
    assert type(exc_info.value) is ContainerError
    assert str(exc_info.value) == "invalid container"


def test_wrong_master_password_is_indistinguishable(tmp_path):
    covers = _make_covers(tmp_path / "covers", 10)
    images = create_record(PASSWORD, MASTER_PASSWORD,
                           covers, tmp_path / "out", n=10, k=8)

    with pytest.raises(ContainerError) as too_few:
        reconstruct_record(images[:7], MASTER_PASSWORD)
    with pytest.raises(ContainerError) as wrong_password:
        reconstruct_record(images[:8], b"wrong master password")
    assert type(wrong_password.value) is type(too_few.value) is ContainerError
    assert str(wrong_password.value) == str(
        too_few.value) == "invalid container"


def test_non_nahan_images_fail_with_same_error(tmp_path):
    covers = _make_covers(tmp_path / "covers", 10)
    images = create_record(PASSWORD, MASTER_PASSWORD,
                           covers, tmp_path / "out", n=10, k=8)

    plain_covers = _make_covers(tmp_path / "plain", 10)
    not_containers = []
    for i, cover in enumerate(plain_covers):
        target = tmp_path / f"not_nahan_{i}.png"
        embed(b"ordinary text, not a Nahan container at all", cover, target)
        not_containers.append(target)

    fake_png = tmp_path / "corrupt.png"
    fake_png.write_bytes(b"not even a real PNG file")

    with pytest.raises(ContainerError) as not_nahan:
        reconstruct_record(not_containers + [fake_png], MASTER_PASSWORD)
    with pytest.raises(ContainerError) as too_few:
        reconstruct_record(images[:7], MASTER_PASSWORD)
    with pytest.raises(ContainerError) as mixed_short:
        reconstruct_record(images[:5] + not_containers[:5], MASTER_PASSWORD)

    assert str(not_nahan.value) == str(too_few.value) == str(
        mixed_short.value) == "invalid container"


def test_duplicate_images_do_not_count_as_extra_shares(tmp_path):
    covers = _make_covers(tmp_path / "covers", 10)
    images = create_record(PASSWORD, MASTER_PASSWORD,
                           covers, tmp_path / "out", n=10, k=8)

    duplicated = images[:7] + images[:7]
    with pytest.raises(ContainerError, match="invalid container"):
        reconstruct_record(duplicated, MASTER_PASSWORD)


def test_shares_from_different_records_do_not_mix(tmp_path):
    covers = _make_covers(tmp_path / "covers", 10)
    images_a = create_record(
        b"password-A", MASTER_PASSWORD, covers, tmp_path / "a", n=10, k=8)
    images_b = create_record(
        b"password-B", MASTER_PASSWORD, covers, tmp_path / "b", n=10, k=8)

    with pytest.raises(ContainerError, match="invalid container"):
        reconstruct_record(images_a[:4] + images_b[:4], MASTER_PASSWORD)

    assert reconstruct_record(
        images_a[:8] + images_b[:4], MASTER_PASSWORD) == b"password-A"


def test_create_record_validates_parameters(tmp_path):
    covers = _make_covers(tmp_path / "covers", 4)
    out = tmp_path / "out"
    with pytest.raises(ValueError):
        create_record(PASSWORD, MASTER_PASSWORD, covers, out, n=4, k=5)
    with pytest.raises(ValueError):
        create_record(PASSWORD, MASTER_PASSWORD, covers, out, n=20, k=10)
    with pytest.raises(ValueError):
        create_record(PASSWORD, MASTER_PASSWORD, covers[:2], out, n=4, k=2)
