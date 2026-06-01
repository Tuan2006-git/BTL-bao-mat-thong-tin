# File: serializer.py
"""
serializer.py
=============
Save and load EncryptedPackage objects to/from disk.

Wire format (binary):
  [4 bytes] nonce_len  (big-endian uint32)
  [N bytes] nonce
  [4 bytes] ct_len     (big-endian uint32)
  [M bytes] ciphertext (with GCM auth tag)
  [4 bytes] meta_len   (big-endian uint32)
  [K bytes] metadata   (UTF-8 JSON)
"""

import struct
from pathlib import Path
from src.crypto_engine import EncryptedPackage, PackageMetadata


def save_package(pkg: EncryptedPackage, path: str) -> None:
    """Persist an EncryptedPackage to a binary file."""
    meta_bytes = pkg.metadata.to_json().encode("utf-8")

    with open(path, "wb") as f:
        # nonce
        f.write(struct.pack(">I", len(pkg.nonce)))
        f.write(pkg.nonce)
        # ciphertext
        f.write(struct.pack(">I", len(pkg.ciphertext)))
        f.write(pkg.ciphertext)
        # metadata JSON
        f.write(struct.pack(">I", len(meta_bytes)))
        f.write(meta_bytes)


def load_package(path: str) -> EncryptedPackage:
    """Load an EncryptedPackage from a binary file."""
    with open(path, "rb") as f:
        # nonce
        (nonce_len,) = struct.unpack(">I", f.read(4))
        nonce = f.read(nonce_len)
        # ciphertext
        (ct_len,) = struct.unpack(">I", f.read(4))
        ciphertext = f.read(ct_len)
        # metadata
        (meta_len,) = struct.unpack(">I", f.read(4))
        meta_bytes = f.read(meta_len)

    metadata = PackageMetadata.from_json(meta_bytes.decode("utf-8"))
    return EncryptedPackage(nonce=nonce, ciphertext=ciphertext, metadata=metadata)