import struct
from pathlib import Path

import numpy as np
from PIL import Image

from nahan.config import LENGTH_PREFIX_BITS


class CapacityError(Exception):
    pass


def _to_rgb_pixels(image_path: Path) -> np.ndarray:
    with Image.open(image_path) as image:
        return np.array(image.convert("RGB"), dtype=np.uint8)


def _bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _bits_to_bytes(bits: np.ndarray) -> bytes:
    return np.packbits(bits).tobytes()


def embed(container_bytes: bytes, cover_image_path: Path, output_path: Path) -> None:
    pixels = _to_rgb_pixels(cover_image_path)
    flat = pixels.reshape(-1)
    total_bits = flat.size
    payload_bits = LENGTH_PREFIX_BITS + len(container_bytes) * 8
    if payload_bits > total_bits:
        raise CapacityError("container does not fit in cover image")

    length_prefix = struct.pack(">I", len(container_bytes))
    bits = np.concatenate((_bytes_to_bits(length_prefix),
                          _bytes_to_bits(container_bytes)))
    flat[:payload_bits] = (flat[:payload_bits] & 0xFE) | bits
    Image.fromarray(flat.reshape(pixels.shape), mode="RGB").save(
        output_path, format="PNG")


def extract(carrier_image_path: Path) -> bytes:
    pixels = _to_rgb_pixels(carrier_image_path)
    flat = pixels.reshape(-1)
    if flat.size < LENGTH_PREFIX_BITS:
        raise CapacityError("image is too small to contain a container")

    length_bits = (flat[:LENGTH_PREFIX_BITS] & 1).astype(np.uint8)
    container_length = struct.unpack(">I", _bits_to_bytes(length_bits))[0]
    payload_bits = LENGTH_PREFIX_BITS + container_length * 8
    if payload_bits > flat.size:
        raise CapacityError("container does not fit in image")

    data_bits = (flat[LENGTH_PREFIX_BITS:payload_bits] & 1).astype(np.uint8)
    return _bits_to_bytes(data_bits)
