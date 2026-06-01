# File: crypto_engine.py

"""

crypto_engine.py

================

Encryption / Decryption engine using AES-256-GCM (authenticated)

with PBKDF2 Password-Based Key Derivation.

"""



import os

import time

import gzip

import zlib

import hashlib

import json

from dataclasses import dataclass, asdict

from typing import Tuple, Literal



from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from cryptography.hazmat.primitives import hashes



# ──────────────────────────────────────────────────────────────────────────────

# Data classes

# ──────────────────────────────────────────────────────────────────────────────



@dataclass

class PackageMetadata:

    """Metadata stored alongside the encrypted payload."""

    filename: str

    original_size: int

    compressed_size: int

    compression_ratio: float

    compression_algorithm: str

    encryption_algorithm: str

    compression_time_ms: float

    encryption_time_ms: float

    sha256_original: str

    salt_hex: str                     # Chuỗi muối (Salt) lưu dưới dạng Hex để tái tạo khóa

    sha256_compressed: str = ""       # hash of compressed bytes (pre-encryption)



    def to_json(self) -> str:

        return json.dumps(asdict(self), indent=2, ensure_ascii=False)



    @staticmethod

    def from_json(raw: str) -> "PackageMetadata":

        return PackageMetadata(**json.loads(raw))





@dataclass

class EncryptedPackage:

    """Wire format: nonce + ciphertext (tag appended by AESGCM)."""

    nonce: bytes

    ciphertext: bytes          # includes 16-byte GCM auth tag at the end

    metadata: PackageMetadata





# ──────────────────────────────────────────────────────────────────────────────

# Chuyên nghiệp: Key Generation từ Password (PBKDF2)

# ──────────────────────────────────────────────────────────────────────────────



SALT_SIZE = 16

PBKDF2_ITERATIONS = 100000



def derive_key_from_password(password: str, salt: bytes) -> bytes:

    """

    Sinh khóa AES 256-bit an toàn từ mật khẩu của người dùng bằng PBKDF2.

    """

    kdf = PBKDF2HMAC(

        algorithm=hashes.SHA256(),

        length=32,                  # 32 bytes = 256 bits

        salt=salt,

        iterations=PBKDF2_ITERATIONS,

    )

    return kdf.derive(password.encode('utf-8'))





# ──────────────────────────────────────────────────────────────────────────────

# Hashing

# ──────────────────────────────────────────────────────────────────────────────



def sha256_bytes(data: bytes) -> str:

    return hashlib.sha256(data).hexdigest()



def sha256_file(path: str) -> str:

    h = hashlib.sha256()

    with open(path, "rb") as f:

        for chunk in iter(lambda: f.read(65536), b""):

            h.update(chunk)

    return h.hexdigest()





# ──────────────────────────────────────────────────────────────────────────────

# Compression

# ──────────────────────────────────────────────────────────────────────────────



def compress(

    data: bytes,

    algorithm: Literal["gzip", "zlib"] = "gzip",

    level: int = 9,

) -> Tuple[bytes, float]:

    """Compress *data* and return (compressed_bytes, elapsed_ms)."""

    t0 = time.perf_counter()

    if algorithm == "gzip":

        compressed = gzip.compress(data, compresslevel=level)

    elif algorithm == "zlib":

        compressed = zlib.compress(data, level)

    else:

        raise ValueError(f"Unsupported compression algorithm: {algorithm}")

    elapsed_ms = (time.perf_counter() - t0) * 1000

    return compressed, elapsed_ms





def decompress(

    data: bytes,

    algorithm: Literal["gzip", "zlib"] = "gzip",

) -> Tuple[bytes, float]:

    """Decompress *data* and return (plain_bytes, elapsed_ms)."""

    t0 = time.perf_counter()

    if algorithm == "gzip":

        plain = gzip.decompress(data)

    elif algorithm == "zlib":

        plain = zlib.decompress(data)

    else:

        raise ValueError(f"Unsupported compression algorithm: {algorithm}")

    elapsed_ms = (time.perf_counter() - t0) * 1000

    return plain, elapsed_ms





# ──────────────────────────────────────────────────────────────────────────────

# Encryption / Decryption (AES-256-GCM)

# ──────────────────────────────────────────────────────────────────────────────



NONCE_SIZE = 12          # 96-bit nonce recommended for GCM

ENCRYPTION_ALG = "AES-256-GCM"





def encrypt(data: bytes, key: bytes) -> Tuple[bytes, bytes, float]:

    """Encrypt *data* with AES-256-GCM. Returns (nonce, ciphertext, elapsed_ms)."""

    if len(key) != 32:

        raise ValueError("AES-256 requires a 32-byte key.")

    nonce = os.urandom(NONCE_SIZE)

    aesgcm = AESGCM(key)

    t0 = time.perf_counter()

    ciphertext = aesgcm.encrypt(nonce, data, None)   # no AAD

    elapsed_ms = (time.perf_counter() - t0) * 1000

    return nonce, ciphertext, elapsed_ms





def decrypt(nonce: bytes, ciphertext: bytes, key: bytes) -> Tuple[bytes, float]:

    """Decrypt *ciphertext* with AES-256-GCM. Raises InvalidTag if auth fails."""

    aesgcm = AESGCM(key)

    t0 = time.perf_counter()

    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    elapsed_ms = (time.perf_counter() - t0) * 1000

    return plaintext, elapsed_ms





# ──────────────────────────────────────────────────────────────────────────────

# High-level send / receive pipeline

# ──────────────────────────────────────────────────────────────────────────────



def send_report(

    filepath: str,

    password: str,                                    # Chuyển từ dùng key sang password

    compression: Literal["gzip", "zlib"] = "gzip",

) -> EncryptedPackage:

    """

    Full sender pipeline với Mật khẩu điều khiển

    """

    with open(filepath, "rb") as f:

        original_data = f.read()



    filename = os.path.basename(filepath)

    original_size = len(original_data)

    hash_original = sha256_bytes(original_data)



    # Bước 1: Sinh chuỗi muối ngẫu nhiên và biến đổi mật khẩu thành khóa bí mật

    salt = os.urandom(SALT_SIZE)

    key = derive_key_from_password(password, salt)



    # Bước 2 – nén dữ liệu

    compressed_data, comp_time = compress(original_data, algorithm=compression)

    compressed_size = len(compressed_data)

    compression_ratio = round(compressed_size / original_size, 4) if original_size else 1.0

    hash_compressed = sha256_bytes(compressed_data)



    # Bước 3 – mã hóa bằng khóa vừa derive

    nonce, ciphertext, enc_time = encrypt(compressed_data, key)



    meta = PackageMetadata(

        filename=filename,

        original_size=original_size,

        compressed_size=compressed_size,

        compression_ratio=compression_ratio,

        compression_algorithm=compression,

        encryption_algorithm=ENCRYPTION_ALG,

        compression_time_ms=round(comp_time, 3),

        encryption_time_ms=round(enc_time, 3),

        sha256_original=hash_original,

        salt_hex=salt.hex(),                          # Ghi nhận Salt Hex vào Metadata

        sha256_compressed=hash_compressed,

    )



    return EncryptedPackage(nonce=nonce, ciphertext=ciphertext, metadata=meta)





def receive_report(

    package: EncryptedPackage,

    password: str,                                    # Chuyển từ dùng key sang password

) -> Tuple[bytes, bool, float, float]:

    """

    Full receiver pipeline: Tái tạo khóa -> Giải mã -> Xác thực -> Giải nén -> Đối chiếu Hash gốc.

    """

    # Bước 1: Trích xuất salt từ metadata để tái cấu trúc lại chính xác chiếc khóa AES ban đầu

    salt = bytes.fromhex(package.metadata.salt_hex)

    key = derive_key_from_password(password, salt)



    # Giải mã (Nếu mật khẩu sai, hàm decrypt sẽ ném ngoại lệ InvalidTag lập tức tại đây)

    compressed_data, dec_ms = decrypt(package.nonce, package.ciphertext, key)



    # Xác thực tính toàn vẹn gói nén

    actual_compressed_hash = sha256_bytes(compressed_data)

    if actual_compressed_hash != package.metadata.sha256_compressed:

        raise ValueError("Compressed data integrity check FAILED after decryption.")



    # Giải nén

    plain_data, decomp_ms = decompress(

        compressed_data, algorithm=package.metadata.compression_algorithm

    )



    # Xác thực tính toàn vẹn văn bản gốc đích thực

    actual_original_hash = sha256_bytes(plain_data)

    integrity_ok = actual_original_hash == package.metadata.sha256_original



    return plain_data, integrity_ok, dec_ms, decomp_ms