"""Archive analyzer focused on ZIP pseudo-encryption, comments, AES, and bomb guards."""

from __future__ import annotations

import io
import struct
import zipfile

from jud.models import Finding, Severity

ZIP_LOCAL_SIG = b"PK\x03\x04"
ZIP_CENTRAL_SIG = b"PK\x01\x02"
ENCRYPTED_FLAG_BIT = 0x0001
AES_EXTRA_ID = 0x9901
MAX_SAFE_RATIO = 100.0


def repair_zip_pseudo_encryption(data: bytes) -> bytes:
    """Clear the encryption flag bit in local and central ZIP headers."""
    buf = bytearray(data)

    pos = 0
    while True:
        idx = buf.find(ZIP_LOCAL_SIG, pos)
        if idx == -1 or idx + 8 > len(buf):
            break
        flags = struct.unpack_from("<H", buf, idx + 6)[0]
        if flags & ENCRYPTED_FLAG_BIT:
            struct.pack_into("<H", buf, idx + 6, flags & ~ENCRYPTED_FLAG_BIT)
        pos = idx + 4

    pos = 0
    while True:
        idx = buf.find(ZIP_CENTRAL_SIG, pos)
        if idx == -1 or idx + 10 > len(buf):
            break
        flags = struct.unpack_from("<H", buf, idx + 8)[0]
        if flags & ENCRYPTED_FLAG_BIT:
            struct.pack_into("<H", buf, idx + 8, flags & ~ENCRYPTED_FLAG_BIT)
        pos = idx + 4

    return bytes(buf)


def _has_aes_extra(extra: bytes) -> bool:
    """Return True if a ZIP extra field advertises WinZip AES encryption."""
    pos = 0
    while pos + 4 <= len(extra):
        header_id, data_size = struct.unpack_from("<HH", extra, pos)
        if header_id == AES_EXTRA_ID:
            return True
        pos += 4 + data_size
    return False


def analyze_zip(data: bytes) -> list[Finding]:
    """Inspect ZIP headers for pseudo-encryption, AES vs ZipCrypto, comments, and bombs."""
    findings: list[Finding] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile:
        return [
            Finding(
                severity=Severity.WARNING,
                category="zip",
                title="Malformed or truncated ZIP structure",
                detail="Python zipfile could not parse the Central Directory cleanly.",
            )
        ]

    with zf:
        if zf.comment:
            findings.append(
                Finding(
                    severity=Severity.WARNING,
                    category="zip",
                    title="ZIP archive comment found",
                    detail=zf.comment.decode("utf-8", errors="replace")[:160],
                )
            )

        pseudo_hits = 0
        aes_hits = 0
        zipcrypto_hits = 0
        bomb_hits = 0

        for info in zf.infolist():
            is_central_enc = bool(info.flag_bits & ENCRYPTED_FLAG_BIT)
            local_flag = 0
            if info.header_offset + 8 <= len(data):
                local_flag = struct.unpack_from("<H", data, info.header_offset + 6)[0]
            is_local_enc = bool(local_flag & ENCRYPTED_FLAG_BIT)

            if is_central_enc != is_local_enc:
                pseudo_hits += 1
            elif is_central_enc and is_local_enc:
                if _has_aes_extra(info.extra) or info.compress_type == 99:
                    aes_hits += 1
                else:
                    zipcrypto_hits += 1

            if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_SAFE_RATIO:
                bomb_hits += 1

        if pseudo_hits:
            findings.append(
                Finding(
                    severity=Severity.CRITICAL,
                    category="zip",
                    title=f"Possible ZIP pseudo-encryption ({pseudo_hits} entry/entries)",
                    detail="Encryption bit differs between local and central headers. Repair before cracking.",
                    suggested_action="repair_zip",
                )
            )
        if aes_hits:
            findings.append(
                Finding(
                    severity=Severity.INFO,
                    category="zip",
                    title=f"AES-encrypted ZIP entries ({aes_hits})",
                    detail="Strong encryption detected via extra field 0x9901 / method 99.",
                )
            )
        if zipcrypto_hits:
            findings.append(
                Finding(
                    severity=Severity.INFO,
                    category="zip",
                    title=f"ZipCrypto-encrypted entries ({zipcrypto_hits})",
                    detail="Legacy ZipCrypto detected (vulnerable to known-plaintext/wordlist attacks).",
                )
            )
        if bomb_hits:
            findings.append(
                Finding(
                    severity=Severity.WARNING,
                    category="zip",
                    title=f"High compression ratio detected ({bomb_hits} entry/entries)",
                    detail="Possible zip bomb. Extract only with size guards enabled.",
                )
            )

    return findings


def analyze_archive(data: bytes, format_name: str) -> list[Finding]:
    """Dispatch archive inspection according to real container format."""
    if format_name == "ZIP":
        return analyze_zip(data)
    return []

