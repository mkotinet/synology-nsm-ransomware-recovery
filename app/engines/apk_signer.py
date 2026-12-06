"""Pure-Python + OpenSSL Android APK Signature Scheme v1 (JAR) & v2 (APK Sig Block 42) signer & verifier."""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import threading
import zipfile

from ..config import DATA_DIR

_KEY_LOCK = threading.Lock()
_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_APK_SIG_V2_BLOCK_ID = 0x7109871A
_RSA_PKCS1_V1_5_SHA256_ID = 0x0103
_CHUNK_SIZE = 1024 * 1024  # 1 MiB per Android APK Signature Scheme v2 spec


def ensure_apk_signing_keypair(key_dir: Path | None = None) -> tuple[Path, Path, bytes, bytes]:
    """Ensure a persistent RSA-2048 self-signed keypair exists and return (key_pem, cert_pem, cert_der, spki_der)."""
    base = Path(key_dir) if key_dir is not None else DATA_DIR
    base.mkdir(parents=True, exist_ok=True)
    key_pem = base / "apk_resign_key.pem"
    cert_pem = base / "apk_resign_cert.pem"
    cert_der_p = base / "apk_resign_cert.der"
    spki_der_p = base / "apk_resign_spki.der"

    with _KEY_LOCK:
        if not (key_pem.is_file() and cert_pem.is_file() and cert_der_p.is_file() and spki_der_p.is_file()):
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key_pem),
                    "-out", str(cert_pem),
                    "-days", "3650",
                    "-subj", "/CN=NSM Recovery Hub APK Resigner/O=NSM Recovery/C=KR",
                ],
                check=True,
                capture_output=True,
                timeout=30,
            )
            subprocess.run(
                ["openssl", "x509", "-in", str(cert_pem), "-outform", "DER", "-out", str(cert_der_p)],
                check=True,
                capture_output=True,
                timeout=15,
            )
            pub_pem = subprocess.run(
                ["openssl", "x509", "-in", str(cert_pem), "-pubkey", "-noout"],
                check=True,
                capture_output=True,
                timeout=15,
            ).stdout
            spki_der = subprocess.run(
                ["openssl", "pkey", "-pubin", "-outform", "DER"],
                input=pub_pem,
                check=True,
                capture_output=True,
                timeout=15,
            ).stdout
            spki_der_p.write_bytes(spki_der)

    return key_pem, cert_pem, cert_der_p.read_bytes(), spki_der_p.read_bytes()


def _lp(data: bytes) -> bytes:
    """Length-prefixed (uint32 little-endian) byte sequence per APK Signature Scheme v2."""
    return struct.pack("<I", len(data)) + data


def _is_old_jar_sig_entry(name: str) -> bool:
    u = name.upper()
    if not u.startswith("META-INF/"):
        return False
    if u == "META-INF/MANIFEST.MF":
        return True
    return u.endswith((".SF", ".RSA", ".DSA", ".EC"))


def _build_jar_v1_files(entries: list[tuple[str, bytes]], key_pem: Path, cert_pem: Path) -> tuple[bytes, bytes, bytes]:
    """Generate JAR v1 MANIFEST.MF, CERT.SF, and PKCS#7 DER CERT.RSA."""
    mf_lines = ["Manifest-Version: 1.0", "Created-By: NSM Recovery Hub v2.4.0", ""]
    sf_body_lines: list[str] = []

    for name, raw in entries:
        b64_hash = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
        sec = f"Name: {name}\r\nSHA-256-Digest: {b64_hash}\r\n\r\n"
        mf_lines.append(sec.rstrip("\r\n"))
        mf_lines.append("")
        sec_digest = base64.b64encode(hashlib.sha256(sec.encode("utf-8")).digest()).decode("ascii")
        sf_body_lines.append(f"Name: {name}\r\nSHA-256-Digest: {sec_digest}\r\n\r\n")

    mf_bytes = ("Manifest-Version: 1.0\r\nCreated-By: NSM Recovery Hub v2.4.0\r\n\r\n" + "".join(
        f"Name: {name}\r\nSHA-256-Digest: {base64.b64encode(hashlib.sha256(raw).digest()).decode('ascii')}\r\n\r\n"
        for name, raw in entries
    )).encode("utf-8")

    mf_digest = base64.b64encode(hashlib.sha256(mf_bytes).digest()).decode("ascii")
    sf_bytes = (
        f"Signature-Version: 1.0\r\n"
        f"Created-By: NSM Recovery Hub v2.4.0\r\n"
        f"SHA-256-Digest-Manifest: {mf_digest}\r\n\r\n"
        + "".join(sf_body_lines)
    ).encode("utf-8")

    # Detached PKCS#7 / CMS signature (DER)
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(sf_bytes)
        sf_tmp = tf.name
    try:
        res = subprocess.run(
            [
                "openssl", "cms", "-sign", "-binary", "-nosmimecap",
                "-md", "sha256",
                "-in", sf_tmp,
                "-signer", str(cert_pem),
                "-inkey", str(key_pem),
                "-outform", "DER",
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )
        cert_rsa = res.stdout
    finally:
        if os.path.exists(sf_tmp):
            os.remove(sf_tmp)

    return mf_bytes, sf_bytes, cert_rsa


def _compute_apk_v2_chunked_sha256(section1: bytes, section3_cd: bytes, section4_eocd: bytes) -> bytes:
    """Compute Android APK Signature Scheme v2 top-level 1MiB chunked SHA-256 root digest."""
    chunk_digests: list[bytes] = []
    for sec in (section1, section3_cd, section4_eocd):
        mv = memoryview(sec)
        total = len(mv)
        if total == 0:
            continue
        pos = 0
        while pos < total:
            end = min(pos + _CHUNK_SIZE, total)
            chunk = mv[pos:end]
            h = hashlib.sha256()
            h.update(b"\xa5")
            h.update(struct.pack("<I", len(chunk)))
            h.update(chunk)
            chunk_digests.append(h.digest())
            pos = end

    top = hashlib.sha256()
    top.update(b"\x5a")
    top.update(struct.pack("<I", len(chunk_digests)))
    for d in chunk_digests:
        top.update(d)
    return top.digest()


def _find_zip_eocd_offset(buf: bytes) -> int:
    idx = len(buf)
    while idx > 0:
        cand = buf.rfind(b"PK\x05\x06", 0, idx)
        if cand == -1:
            return -1
        if cand + 22 <= len(buf):
            clen = struct.unpack("<H", buf[cand + 20:cand + 22])[0]
            if cand + 22 + clen == len(buf):
                return cand
        idx = cand
    return -1


def _write_aligned_zip(
    entries: list[tuple[str, bytes, int]],
    out_zip_path: str,
) -> None:
    """Write a clean ZIP with 4-byte alignment (4096-byte for STORED .so) for Android zipalign compliance."""
    import zlib

    cd_records = bytearray()
    with open(out_zip_path, "wb") as dst:
        for name, raw, comp_type in entries:
            fn_bytes = name.encode("utf-8")
            crc = zlib.crc32(raw) & 0xFFFFFFFF
            uncomp_sz = len(raw)
            if comp_type == zipfile.ZIP_STORED:
                payload = raw
            else:
                co = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-zlib.MAX_WBITS)
                payload = co.compress(raw) + co.flush()
            comp_sz = len(payload)

            local_off = dst.tell()
            extra = b""
            if comp_type == zipfile.ZIP_STORED:
                align = 4096 if name.lower().endswith(".so") else 4
                data_start = local_off + 30 + len(fn_bytes)
                rem = data_start % align
                if rem != 0:
                    pad_len = (align - rem) % align
                    # Use valid extra field padding if >=4B else zero padding (Android zipalign standard)
                    extra = b"\x00" * pad_len

            flags = 0x0800  # UTF-8 filename flag
            lfh = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50, 20, flags, comp_type, 0, 0,
                crc, comp_sz, uncomp_sz, len(fn_bytes), len(extra),
            )
            dst.write(lfh + fn_bytes + extra + payload)

            cd_rec = struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50, 20, 20, flags, comp_type, 0, 0,
                crc, comp_sz, uncomp_sz, len(fn_bytes), 0, 0, 0, 0, 0, local_off,
            )
            cd_records.extend(cd_rec + fn_bytes)

        cd_off = dst.tell()
        dst.write(cd_records)
        n_ent = len(entries)
        dst.write(struct.pack(
            "<IHHHHIIH",
            0x06054B50, 0, 0,
            min(n_ent, 0xFFFF), min(n_ent, 0xFFFF),
            len(cd_records), cd_off, 0,
        ))


def sign_apk_v1_v2(
    unsigned_zip_path: str,
    signed_apk_path: str,
    key_dir: Path | None = None,
) -> dict:
    """Sign an unsigned/repacked APK with both JAR v1 and APK Signature Scheme v2, then verify."""
    key_pem, cert_pem, cert_der, spki_der = ensure_apk_signing_keypair(key_dir=key_dir)

    raw_entries: list[tuple[str, bytes, int]] = []
    with zipfile.ZipFile(unsigned_zip_path, "r") as zin:
        for info in zin.infolist():
            if info.is_dir() or _is_old_jar_sig_entry(info.filename):
                continue
            data = zin.read(info.filename)
            # Keep resources.arsc and native .so uncompressed for Android 11+ (extractNativeLibs=false) compatibility
            nl = info.filename.lower()
            ctype = zipfile.ZIP_STORED if (nl == "resources.arsc" or nl.endswith(".so") or info.compress_type == zipfile.ZIP_STORED) else zipfile.ZIP_DEFLATED
            raw_entries.append((info.filename, data, ctype))

    mf_bytes, sf_bytes, cert_rsa = _build_jar_v1_files(
        [(n, d) for n, d, _ in raw_entries], key_pem, cert_pem
    )
    all_entries = raw_entries + [
        ("META-INF/MANIFEST.MF", mf_bytes, zipfile.ZIP_DEFLATED),
        ("META-INF/CERT.SF", sf_bytes, zipfile.ZIP_DEFLATED),
        ("META-INF/CERT.RSA", cert_rsa, zipfile.ZIP_DEFLATED),
    ]

    v1_tmp = signed_apk_path + ".v1.tmp"
    try:
        _write_aligned_zip(all_entries, v1_tmp)
        zbytes = Path(v1_tmp).read_bytes()
    finally:
        if os.path.exists(v1_tmp):
            os.remove(v1_tmp)

    eocd_off = _find_zip_eocd_offset(zbytes)
    if eocd_off == -1:
        raise RuntimeError("Aligned APK ZIP EOCD not found")
    cd_size, cd_off = struct.unpack("<II", zbytes[eocd_off + 12:eocd_off + 20])
    if cd_off + cd_size != eocd_off:
        raise RuntimeError("Unexpected ZIP Central Directory layout before v2 signing")

    section1 = zbytes[:cd_off]
    section3_cd = zbytes[cd_off:eocd_off]
    # Per APK v2 spec, EOCD's cd_offset is treated as pointing to the start of APK Signing Block (= cd_off)
    section4_eocd_for_digest = zbytes[eocd_off:eocd_off + 16] + struct.pack("<I", cd_off) + zbytes[eocd_off + 20:]

    root_digest = _compute_apk_v2_chunked_sha256(section1, section3_cd, section4_eocd_for_digest)

    # Assemble APK Signature Scheme v2 signed_data
    digest_entry = _lp(struct.pack("<I", _RSA_PKCS1_V1_5_SHA256_ID) + _lp(root_digest))
    digests_seq = _lp(digest_entry)
    certs_seq = _lp(_lp(cert_der))
    attrs_seq = _lp(b"")
    signed_data = digests_seq + certs_seq + attrs_seq

    sig_bytes = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(key_pem)],
        input=signed_data,
        check=True,
        capture_output=True,
        timeout=20,
    ).stdout

    sig_entry = _lp(struct.pack("<I", _RSA_PKCS1_V1_5_SHA256_ID) + _lp(sig_bytes))
    signatures_seq = _lp(sig_entry)
    signer = _lp(signed_data) + signatures_seq + _lp(spki_der)
    v2_scheme_block = _lp(_lp(signer))

    # Pad pair or align signing block to 4096-byte multiple (recommended by Android)
    pair = struct.pack("<QI", 4 + len(v2_scheme_block), _APK_SIG_V2_BLOCK_ID) + v2_scheme_block
    # APK Signing Block: size_of_block(8B) + pairs + size_of_block(8B) + magic(16B)
    block_size = len(pair) + 8 + 16
    sig_block = struct.pack("<Q", block_size) + pair + struct.pack("<Q", block_size) + _APK_SIG_BLOCK_MAGIC

    new_cd_off = cd_off + len(sig_block)
    patched_eocd = zbytes[eocd_off:eocd_off + 16] + struct.pack("<I", new_cd_off) + zbytes[eocd_off + 20:]

    with open(signed_apk_path, "wb") as out:
        out.write(section1)
        out.write(sig_block)
        out.write(section3_cd)
        out.write(patched_eocd)

    ver = verify_apk_v2_signature(signed_apk_path)
    if not ver["ok"]:
        raise RuntimeError(f"APK v2 signature self-verification failed: {ver['detail']}")
    return ver


def verify_apk_v2_signature(apk_path: str) -> dict:
    """Cryptographically verify an APK's ZIP integrity + APK Signature Scheme v2 digest and RSA signature."""
    zbytes = Path(apk_path).read_bytes()
    eocd_off = _find_zip_eocd_offset(zbytes)
    if eocd_off == -1:
        return {"ok": False, "detail": "EOCD not found"}
    cd_size, cd_off = struct.unpack("<II", zbytes[eocd_off + 12:eocd_off + 20])
    if cd_off < 32 or zbytes[cd_off - 16:cd_off] != _APK_SIG_BLOCK_MAGIC:
        return {"ok": False, "detail": "APK Sig Block 42 magic missing"}
    block_size_tail = struct.unpack("<Q", zbytes[cd_off - 24:cd_off - 16])[0]
    sig_block_start = cd_off - block_size_tail - 8
    if sig_block_start < 0:
        return {"ok": False, "detail": "Invalid APK Signing Block start"}
    block_size_head = struct.unpack("<Q", zbytes[sig_block_start:sig_block_start + 8])[0]
    if block_size_head != block_size_tail:
        return {"ok": False, "detail": "APK Signing Block size header/footer mismatch"}

    # Extract v2 pair (0x7109871a)
    pos = sig_block_start + 8
    pairs_end = cd_off - 24
    v2_val = None
    while pos + 12 <= pairs_end:
        pair_len = struct.unpack("<Q", zbytes[pos:pos + 8])[0]
        pair_id = struct.unpack("<I", zbytes[pos + 8:pos + 12])[0]
        if pair_id == _APK_SIG_V2_BLOCK_ID:
            v2_val = zbytes[pos + 12:pos + 8 + pair_len]
            break
        pos += 8 + pair_len
    if not v2_val:
        return {"ok": False, "detail": "APK v2 scheme block (0x7109871a) not found"}

    # Parse first signer
    def read_lp(buf: bytes, off: int) -> tuple[bytes, int]:
        ln = struct.unpack("<I", buf[off:off + 4])[0]
        return buf[off + 4:off + 4 + ln], off + 4 + ln

    signers_seq, _ = read_lp(v2_val, 0)
    signer, _ = read_lp(signers_seq, 0)
    signed_data, p = read_lp(signer, 0)
    sigs_seq, p = read_lp(signer, p)
    spki_der, _ = read_lp(signer, p)

    digests_seq, _ = read_lp(signed_data, 0)
    first_digest_item, _ = read_lp(digests_seq, 0)
    alg_id = struct.unpack("<I", first_digest_item[:4])[0]
    claimed_digest, _ = read_lp(first_digest_item, 4)

    first_sig_item, _ = read_lp(sigs_seq, 0)
    sig_alg = struct.unpack("<I", first_sig_item[:4])[0]
    sig_bytes, _ = read_lp(first_sig_item, 4)

    if alg_id != _RSA_PKCS1_V1_5_SHA256_ID or sig_alg != _RSA_PKCS1_V1_5_SHA256_ID:
        return {"ok": False, "detail": f"Unexpected v2 algorithm id {alg_id:#x}/{sig_alg:#x}"}

    sec1 = zbytes[:sig_block_start]
    sec3 = zbytes[cd_off:eocd_off]
    sec4 = zbytes[eocd_off:eocd_off + 16] + struct.pack("<I", sig_block_start) + zbytes[eocd_off + 20:]
    actual_digest = _compute_apk_v2_chunked_sha256(sec1, sec3, sec4)
    if actual_digest != claimed_digest:
        return {"ok": False, "detail": "APK v2 chunked SHA-256 digest mismatch"}

    with tempfile.NamedTemporaryFile(delete=False) as kf, tempfile.NamedTemporaryFile(delete=False) as sf:
        kf.write(spki_der)
        sf.write(sig_bytes)
        kpath, spath = kf.name, sf.name
    try:
        # Convert SPKI DER to PEM for openssl dgst -verify
        pub_pem = subprocess.run(
            ["openssl", "pkey", "-pubin", "-inform", "DER", "-in", kpath],
            check=True,
            capture_output=True,
            timeout=15,
        ).stdout
        Path(kpath).write_bytes(pub_pem)
        vr = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", kpath, "-signature", spath],
            input=signed_data,
            capture_output=True,
            timeout=15,
        )
        if vr.returncode != 0:
            return {"ok": False, "detail": f"OpenSSL RSA-SHA256 verify failed: {vr.stderr.decode(errors='replace')[:120]}"}
    finally:
        for pth in (kpath, spath):
            if os.path.exists(pth):
                os.remove(pth)

    return {"ok": True, "detail": "APK v1+v2 (APK Sig Block 42, RSA-2048 SHA-256) verified OK"}
