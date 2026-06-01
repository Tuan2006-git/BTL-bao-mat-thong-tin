# File: test_pipeline_unittest.py
"""
tests/test_pipeline_unittest.py
================================
Same coverage as test_pipeline.py but using stdlib unittest only.

Run:
    python -m unittest tests.test_pipeline_unittest -v
    # or from project root:
    python run_tests.py
"""

import os
import json
import copy
import tempfile
import unittest

from cryptography.exceptions import InvalidTag

from src.crypto_engine import (
    generate_key,
    sha256_bytes,
    sha256_file,
    compress,
    decompress,
    encrypt,
    decrypt,
    send_report,
    receive_report,
    PackageMetadata,
    EncryptedPackage,
)
from src.serializer import save_package, load_package


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def _sample_data() -> bytes:
    lines = ["date,account_id,description,debit,credit,balance,currency\n"]
    for i in range(2000):
        lines.append(
            f"2024-01-{(i%28)+1:02d},ACC-{i:05d},{i*1.5:.2f},Payment #{i}\n"
        )
    return "".join(lines).encode("utf-8")


def _write_temp_report(data: bytes, tmp_dir: str, name: str = "test_report.csv") -> str:
    path = os.path.join(tmp_dir, name)
    with open(path, "wb") as f:
        f.write(data)
    return path


# ──────────────────────────────────────────────────────────────────────────────
# 1. Key generation
# ──────────────────────────────────────────────────────────────────────────────

class TestKeyGeneration(unittest.TestCase):
    def test_key_length_256bit(self):
        self.assertEqual(len(generate_key(256)), 32)

    def test_key_length_128bit(self):
        self.assertEqual(len(generate_key(128)), 16)

    def test_keys_are_unique(self):
        keys = {generate_key() for _ in range(100)}
        self.assertEqual(len(keys), 100)


# ──────────────────────────────────────────────────────────────────────────────
# 2. Hashing
# ──────────────────────────────────────────────────────────────────────────────

class TestHashing(unittest.TestCase):
    def setUp(self):
        self.data = _sample_data()

    def test_sha256_deterministic(self):
        self.assertEqual(sha256_bytes(self.data), sha256_bytes(self.data))

    def test_sha256_empty(self):
        expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        self.assertEqual(sha256_bytes(b""), expected)

    def test_sha256_sensitivity(self):
        modified = self.data[:-1] + bytes([self.data[-1] ^ 0xFF])
        self.assertNotEqual(sha256_bytes(self.data), sha256_bytes(modified))

    def test_sha256_file_matches_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_temp_report(self.data, tmp)
            self.assertEqual(sha256_file(path), sha256_bytes(self.data))


# ──────────────────────────────────────────────────────────────────────────────
# 3. Compression
# ──────────────────────────────────────────────────────────────────────────────

class TestCompression(unittest.TestCase):
    def setUp(self):
        self.data = _sample_data()

    def _roundtrip(self, algo):
        compressed, _ = compress(self.data, algorithm=algo)
        decompressed, _ = decompress(compressed, algorithm=algo)
        self.assertEqual(decompressed, self.data)

    def test_roundtrip_gzip(self):
        self._roundtrip("gzip")

    def test_roundtrip_zlib(self):
        self._roundtrip("zlib")

    def test_reduces_size_gzip(self):
        compressed, _ = compress(self.data, algorithm="gzip")
        self.assertLess(len(compressed), len(self.data))

    def test_reduces_size_zlib(self):
        compressed, _ = compress(self.data, algorithm="zlib")
        self.assertLess(len(compressed), len(self.data))

    def test_timing_returned(self):
        _, ms = compress(self.data)
        self.assertGreaterEqual(ms, 0)

    def test_unsupported_compress_raises(self):
        with self.assertRaises(ValueError):
            compress(self.data, algorithm="bzip2")  # type: ignore

    def test_unsupported_decompress_raises(self):
        compressed, _ = compress(self.data)
        with self.assertRaises(ValueError):
            decompress(compressed, algorithm="bzip2")  # type: ignore


# ──────────────────────────────────────────────────────────────────────────────
# 4. Encryption / Decryption
# ──────────────────────────────────────────────────────────────────────────────

class TestEncryption(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()
        self.data = _sample_data()

    def test_roundtrip(self):
        nonce, ct, _ = encrypt(self.data, self.key)
        plain, _ = decrypt(nonce, ct, self.key)
        self.assertEqual(plain, self.data)

    def test_ciphertext_differs_from_plaintext(self):
        _, ct, _ = encrypt(self.data, self.key)
        self.assertNotEqual(ct, self.data)

    def test_wrong_key_raises(self):
        nonce, ct, _ = encrypt(self.data, self.key)
        with self.assertRaises(InvalidTag):
            decrypt(nonce, ct, generate_key())

    def test_tampered_ciphertext_raises(self):
        nonce, ct, _ = encrypt(self.data, self.key)
        tampered = bytearray(ct)
        tampered[10] ^= 0xFF
        with self.assertRaises(InvalidTag):
            decrypt(nonce, bytes(tampered), self.key)

    def test_tampered_nonce_raises(self):
        nonce, ct, _ = encrypt(self.data, self.key)
        bad_nonce = bytes([b ^ 0x01 for b in nonce])
        with self.assertRaises(InvalidTag):
            decrypt(bad_nonce, ct, self.key)

    def test_short_key_raises(self):
        with self.assertRaises(ValueError):
            encrypt(self.data, b"short_key")

    def test_nonce_is_12_bytes(self):
        nonce, _, _ = encrypt(self.data, self.key)
        self.assertEqual(len(nonce), 12)

    def test_unique_nonces(self):
        nonces = {encrypt(self.data, self.key)[0] for _ in range(50)}
        self.assertEqual(len(nonces), 50)


# ──────────────────────────────────────────────────────────────────────────────
# 5. Full pipeline – happy path & tamper tests
# ──────────────────────────────────────────────────────────────────────────────

class TestFullPipeline(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()
        self.data = _sample_data()
        self.tmp = tempfile.mkdtemp()
        self.report = _write_temp_report(self.data, self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ── Happy paths ───────────────────────────────────────────────────────────

    def test_happy_path_gzip(self):
        pkg = send_report(self.report, self.key, compression="gzip")
        plain, ok, _, _ = receive_report(pkg, self.key)
        self.assertTrue(ok)
        self.assertEqual(plain, self.data)

    def test_happy_path_zlib(self):
        pkg = send_report(self.report, self.key, compression="zlib")
        plain, ok, _, _ = receive_report(pkg, self.key)
        self.assertTrue(ok)
        self.assertEqual(plain, self.data)

    def test_metadata_fields_populated(self):
        pkg = send_report(self.report, self.key)
        m = pkg.metadata
        self.assertEqual(m.filename, "test_report.csv")
        self.assertEqual(m.original_size, len(self.data))
        self.assertLess(m.compressed_size, m.original_size)
        self.assertGreater(m.compression_ratio, 0)
        self.assertLess(m.compression_ratio, 1)
        self.assertEqual(m.sha256_original, sha256_bytes(self.data))
        self.assertEqual(m.encryption_algorithm, "AES-256-GCM")
        self.assertGreaterEqual(m.compression_time_ms, 0)
        self.assertGreaterEqual(m.encryption_time_ms, 0)

    # ── Tamper tests ──────────────────────────────────────────────────────────

    def test_tampered_ciphertext_detected(self):
        pkg = send_report(self.report, self.key)
        bad_ct = bytearray(pkg.ciphertext)
        bad_ct[20] ^= 0xAB
        bad_pkg = EncryptedPackage(pkg.nonce, bytes(bad_ct), pkg.metadata)
        with self.assertRaises(InvalidTag):
            receive_report(bad_pkg, self.key)

    def test_tampered_compressed_data_detected(self):
        pkg = send_report(self.report, self.key)
        compressed, _ = decrypt(pkg.nonce, pkg.ciphertext, self.key)
        tampered = bytearray(compressed)
        tampered[5] ^= 0xFF
        nonce2, ct2, _ = encrypt(bytes(tampered), self.key)
        bad_pkg = EncryptedPackage(nonce2, ct2, pkg.metadata)
        with self.assertRaises(ValueError, msg="integrity check FAILED"):
            receive_report(bad_pkg, self.key)

    def test_wrong_key_end_to_end(self):
        pkg = send_report(self.report, self.key)
        with self.assertRaises(InvalidTag):
            receive_report(pkg, generate_key())

    def test_hash_mismatch_detected(self):
        pkg = send_report(self.report, self.key)
        bad_meta = PackageMetadata(
            filename=pkg.metadata.filename,
            original_size=pkg.metadata.original_size,
            compressed_size=pkg.metadata.compressed_size,
            compression_ratio=pkg.metadata.compression_ratio,
            compression_algorithm=pkg.metadata.compression_algorithm,
            encryption_algorithm=pkg.metadata.encryption_algorithm,
            compression_time_ms=pkg.metadata.compression_time_ms,
            encryption_time_ms=pkg.metadata.encryption_time_ms,
            sha256_original="deadbeef" * 8,
            sha256_compressed=pkg.metadata.sha256_compressed,
        )
        bad_pkg = EncryptedPackage(pkg.nonce, pkg.ciphertext, bad_meta)
        _, integrity_ok, _, _ = receive_report(bad_pkg, self.key)
        self.assertFalse(integrity_ok)


# ──────────────────────────────────────────────────────────────────────────────
# 6. Serializer
# ──────────────────────────────────────────────────────────────────────────────

class TestSerializer(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()
        self.data = _sample_data()
        self.tmp = tempfile.mkdtemp()
        self.report = _write_temp_report(self.data, self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_save_load_roundtrip(self):
        pkg = send_report(self.report, self.key)
        out = os.path.join(self.tmp, "report.sfr")
        save_package(pkg, out)
        loaded = load_package(out)
        self.assertEqual(loaded.nonce, pkg.nonce)
        self.assertEqual(loaded.ciphertext, pkg.ciphertext)
        self.assertEqual(loaded.metadata.sha256_original, pkg.metadata.sha256_original)

    def test_loaded_decrypts_correctly(self):
        pkg = send_report(self.report, self.key)
        out = os.path.join(self.tmp, "report.sfr")
        save_package(pkg, out)
        loaded = load_package(out)
        plain, ok, _, _ = receive_report(loaded, self.key)
        self.assertTrue(ok)
        self.assertEqual(plain, self.data)


# ──────────────────────────────────────────────────────────────────────────────
# 7. Metadata serialization
# ──────────────────────────────────────────────────────────────────────────────

class TestMetadata(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()
        self.data = _sample_data()
        self.tmp = tempfile.mkdtemp()
        self.report = _write_temp_report(self.data, self.tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_json_roundtrip(self):
        pkg = send_report(self.report, self.key)
        restored = PackageMetadata.from_json(pkg.metadata.to_json())
        self.assertEqual(restored.sha256_original, pkg.metadata.sha256_original)
        self.assertEqual(restored.original_size, pkg.metadata.original_size)

    def test_json_contains_required_fields(self):
        pkg = send_report(self.report, self.key)
        data = json.loads(pkg.metadata.to_json())
        required = {
            "filename", "original_size", "compressed_size",
            "compression_ratio", "compression_algorithm",
            "encryption_algorithm", "compression_time_ms",
            "encryption_time_ms", "sha256_original",
        }
        self.assertTrue(required.issubset(data.keys()))


# ──────────────────────────────────────────────────────────────────────────────
# 8. Edge cases
# ──────────────────────────────────────────────────────────────────────────────

class TestEdgeCases(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_empty_file(self):
        path = _write_temp_report(b"", self.tmp, "empty.csv")
        pkg = send_report(path, self.key)
        plain, ok, _, _ = receive_report(pkg, self.key)
        self.assertTrue(ok)
        self.assertEqual(plain, b"")

    def test_single_byte_file(self):
        path = _write_temp_report(b"X", self.tmp, "one.csv")
        pkg = send_report(path, self.key)
        plain, ok, _, _ = receive_report(pkg, self.key)
        self.assertTrue(ok)
        self.assertEqual(plain, b"X")

    def test_binary_file(self):
        data = os.urandom(4096)
        path = _write_temp_report(data, self.tmp, "binary.bin")
        pkg = send_report(path, self.key)
        plain, ok, _, _ = receive_report(pkg, self.key)
        self.assertTrue(ok)
        self.assertEqual(plain, data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
