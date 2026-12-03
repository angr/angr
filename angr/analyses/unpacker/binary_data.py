from __future__ import annotations

from cle import Backend


def get_binary_data(binary: Backend) -> bytes:
    """
    Return the original file bytes of a loaded object, including objects loaded from streams or containers.
    """
    if binary.cached_content is not None:
        return binary.cached_content
    if binary.binary is None:
        raise ValueError("Unpacking requires cached file bytes or a file-backed main object")
    with open(binary.binary, "rb") as f:
        return f.read()
