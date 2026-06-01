# File: benchmark.py
"""
benchmark.py
============
Generate synthetic financial-report files and benchmark the full pipeline
using password-based encryption (PBKDF2).
"""

import os
import time
import random
import string
import tempfile
from typing import List, Dict
from dataclasses import dataclass

# Cập nhật: Loại bỏ generate_key
from src.crypto_engine import send_report, receive_report


# Mật khẩu cố định dùng riêng cho các phiên đo lường hiệu năng Hệ thống
BENCHMARK_PASSWORD = "Dnu@2026_BenchmarkPassword"


# ──────────────────────────────────────────────────────────────────────────────
# Sample data generation
# ──────────────────────────────────────────────────────────────────────────────

def _generate_csv_content(target_bytes: int) -> bytes:
    """
    Generate a realistic-looking CSV financial report of roughly *target_bytes*.
    The content is repetitive text (like real reports), so it compresses well.
    """
    header = (
        "date,account_id,description,debit,credit,balance,currency,branch,notes\n"
    )
    row_template = (
        "{date},ACC-{acc},Payment to vendor {vnd},{debit:.2f},{credit:.2f},"
        "{balance:.2f},VND,HN-{branch},Auto-generated transaction record\n"
    )

    rows = []
    total = len(header)
    day = 1
    while total < target_bytes:
        row = row_template.format(
            date=f"2024-{(day % 12) + 1:02d}-{(day % 28) + 1:02d}",
            acc=random.randint(10000, 99999),
            vnd=random.randint(1, 999),
            debit=random.uniform(0, 50_000_000),
            credit=random.uniform(0, 50_000_000),
            balance=random.uniform(-1_000_000, 100_000_000),
            branch=random.randint(1, 50),
        )
        rows.append(row)
        total += len(row)
        day += 1

    content = header + "".join(rows)
    return content[:target_bytes].encode("utf-8")


@dataclass
class BenchmarkResult:
    filename: str
    original_size_mb: float
    compressed_size_mb: float
    compression_ratio_pct: float
    compression_time_ms: float
    encryption_time_ms: float
    decryption_time_ms: float
    decompression_time_ms: float
    integrity_ok: bool


def run_benchmark(sizes_mb: List[float] = [1, 5, 10]) -> List[BenchmarkResult]:
    """
    Run the full pipeline for each requested size and return timing results.
    """
    # Thay đổi: Không sinh key ngẫu nhiên tại đây nữa, quy trình sẽ dùng mật khẩu
    results: List[BenchmarkResult] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        for size_mb in sizes_mb:
            target_bytes = int(size_mb * 1024 * 1024)
            filename = f"financial_report_{size_mb}MB.csv"
            filepath = os.path.join(tmpdir, filename)

            # Write synthetic report
            content = _generate_csv_content(target_bytes)
            with open(filepath, "wb") as f:
                f.write(content)

            # ── SEND ──────────────────────────────────────────────────────────
            # Cập nhật: Truyền chuỗi mật khẩu thay cho biến key
            pkg = send_report(filepath, BENCHMARK_PASSWORD, compression="gzip")

            # ── RECEIVE ───────────────────────────────────────────────────────
            # Cập nhật: Truyền chuỗi mật khẩu để bên nhận tự phục hồi khóa mật mã
            _plain, integrity_ok, dec_ms, decomp_ms = receive_report(pkg, BENCHMARK_PASSWORD)

            results.append(BenchmarkResult(
                filename=filename,
                original_size_mb=round(pkg.metadata.original_size / 1_048_576, 3),
                compressed_size_mb=round(pkg.metadata.compressed_size / 1_048_576, 3),
                compression_ratio_pct=round((1 - pkg.metadata.compression_ratio) * 100, 1),
                compression_time_ms=pkg.metadata.compression_time_ms,
                encryption_time_ms=pkg.metadata.encryption_time_ms,
                decryption_time_ms=round(dec_ms, 3),
                decompression_time_ms=round(decomp_ms, 3),
                integrity_ok=integrity_ok,
            ))

    return results


def print_benchmark_table(results: List[BenchmarkResult]) -> None:
    """Pretty-print a benchmark results table."""
    sep = "─" * 110
    header = (
        f"{'File':<30} {'Orig(MB)':>9} {'Comp(MB)':>9} {'Ratio%':>7} "
        f"{'Comp(ms)':>10} {'Enc(ms)':>9} {'Dec(ms)':>9} {'Decomp(ms)':>11} {'OK':>4}"
    )
    print(f"\n{'BENCHMARK RESULTS (PBKDF2 + AES-GCM)':^110}")
    print(sep)
    print(header)
    print(sep)
    for r in results:
        print(
            f"{r.filename:<30} {r.original_size_mb:>9.3f} {r.compressed_size_mb:>9.3f} "
            f"{r.compression_ratio_pct:>7.1f} {r.compression_time_ms:>10.2f} "
            f"{r.encryption_time_ms:>9.2f} {r.decryption_time_ms:>9.2f} "
            f"{r.decompression_time_ms:>11.2f} {'✓' if r.integrity_ok else '✗':>4}"
        )
    print(sep)