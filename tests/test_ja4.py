"""Tests for defensestack.ja4 — pure-Python JA4 fingerprinter.

Covers:
- TLS-record + handshake-body parsing
- GREASE filtering (RFC 8701)
- TLS 1.3 detection via supported_versions
- SNI presence (d/i)
- ALPN cases: h2, http/1.1, no ALPN, non-printable
- Cipher / extension count capping at 99
- Hash determinism (same inputs → same output)
- Hash sensitivity (one cipher difference → different b)
- Format compliance (regex + part lengths)
"""
from __future__ import annotations

import re
import struct

import pytest

from defensestack.ja4 import (
    EXT_ALPN,
    EXT_SERVER_NAME,
    EXT_SIGNATURE_ALGORITHMS,
    EXT_SUPPORTED_VERSIONS,
    find_client_hello,
    is_grease,
    parse_client_hello,
    parse_tls_record,
)


# ── Builders ─────────────────────────────────────────────────────────


def build_client_hello(
    ciphers: list[int],
    extensions: list[tuple[int, bytes]] | None = None,
    legacy_version: int = 0x0303,
    session_id: bytes = b"",
    compression_methods: bytes = b"\x00",
) -> bytes:
    """Build a Client Hello body (the bytes after the 4-byte handshake header)."""
    body = struct.pack(">H", legacy_version)
    body += b"\x00" * 32
    body += struct.pack(">B", len(session_id)) + session_id
    cs = b"".join(struct.pack(">H", c) for c in ciphers)
    body += struct.pack(">H", len(cs)) + cs
    body += struct.pack(">B", len(compression_methods)) + compression_methods
    if extensions is not None:
        ext_buf = b""
        for ext_type, ext_data in extensions:
            ext_buf += struct.pack(">HH", ext_type, len(ext_data)) + ext_data
        body += struct.pack(">H", len(ext_buf)) + ext_buf
    return body


def wrap_in_tls_record(handshake_body: bytes) -> bytes:
    """Wrap a Client Hello body in handshake header + TLS record header."""
    handshake = b"\x01" + struct.pack(">I", len(handshake_body))[1:] + handshake_body
    record = b"\x16" + b"\x03\x01" + struct.pack(">H", len(handshake)) + handshake
    return record


def sni_extension_data(name: str) -> bytes:
    """server_name extension payload for a single host_name entry."""
    name_bytes = name.encode("ascii")
    server_name = b"\x00" + struct.pack(">H", len(name_bytes)) + name_bytes
    return struct.pack(">H", len(server_name)) + server_name


def supported_versions_data(versions: list[int]) -> bytes:
    inner = b"".join(struct.pack(">H", v) for v in versions)
    return struct.pack(">B", len(inner)) + inner


def alpn_data(protocols: list[bytes]) -> bytes:
    inner = b""
    for p in protocols:
        inner += struct.pack(">B", len(p)) + p
    return struct.pack(">H", len(inner)) + inner


def sigalgs_data(algs: list[int]) -> bytes:
    inner = b"".join(struct.pack(">H", a) for a in algs)
    return struct.pack(">H", len(inner)) + inner


# ── Helpers ──────────────────────────────────────────────────────────


JA4_REGEX = re.compile(r"^[tq](?:13|12|11|10|s3|s2|00)[di]\d{2}\d{2}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")


# ── GREASE filter ────────────────────────────────────────────────────


def test_is_grease_recognises_all_16_values():
    expected = {0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
                0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}
    for v in expected:
        assert is_grease(v), f"{v:#06x} should be GREASE"
    # Sanity: real cipher / extension values should not be flagged.
    for not_grease in (0x002b, 0x0000, 0x0010, 0x1301, 0x1302, 0xc02f, 0xc030):
        assert not is_grease(not_grease)


# ── Minimal TLS 1.2 Client Hello ─────────────────────────────────────


def test_minimal_tls12_no_extensions_no_sni_no_alpn():
    body = build_client_hello(ciphers=[0xc02f, 0xc030, 0x009c, 0x009d])
    j = parse_client_hello(body)
    # No extensions block omitted via extensions=None: omitted entirely.
    assert j.tls_version == "12"
    assert j.sni_present is False
    assert j.alpn == "00"
    assert j.cipher_count == 4
    assert j.extension_count == 0
    assert j.a == "t12i0400" + "00"  # alpn '00' suffix


# ── GREASE in cipher list is filtered ────────────────────────────────


def test_grease_ciphers_filtered_from_count_and_hash():
    plain_ciphers = [0xc02f, 0xc030, 0x009c]
    with_grease = [0x0a0a, 0xc02f, 0xc030, 0x1a1a, 0x009c, 0xfafa]

    j_plain = parse_client_hello(build_client_hello(plain_ciphers))
    j_grease = parse_client_hello(build_client_hello(with_grease))

    # Same effective ciphers → same b hash, same cc count.
    assert j_plain.cipher_count == 3
    assert j_grease.cipher_count == 3
    assert j_plain.b == j_grease.b


def test_grease_extensions_filtered():
    """A GREASE extension type is not counted nor hashed."""
    exts = [
        (0x0a0a, b""),                      # GREASE — should be filtered
        (EXT_SUPPORTED_VERSIONS, supported_versions_data([0x0304])),
        (EXT_SIGNATURE_ALGORITHMS, sigalgs_data([0x0403])),
    ]
    j = parse_client_hello(build_client_hello([0x1301, 0x1302], exts))
    assert j.extension_count == 2  # GREASE excluded


# ── TLS 1.3 detection ────────────────────────────────────────────────


def test_supported_versions_drives_version_to_13():
    """Even with legacy_version=0x0303, TLS 1.3 should win when advertised."""
    exts = [(EXT_SUPPORTED_VERSIONS, supported_versions_data([0x0a0a, 0x0304, 0x0303]))]
    j = parse_client_hello(build_client_hello([0x1301], exts, legacy_version=0x0303))
    assert j.tls_version == "13"


def test_supported_versions_grease_only_falls_back_to_legacy():
    """Pathological case: only GREASE in supported_versions → legacy wins."""
    exts = [(EXT_SUPPORTED_VERSIONS, supported_versions_data([0x0a0a, 0x1a1a]))]
    j = parse_client_hello(build_client_hello([0xc02f], exts, legacy_version=0x0303))
    assert j.tls_version == "12"


# ── SNI present / absent ─────────────────────────────────────────────


def test_sni_present_sets_d_and_records_name():
    exts = [(EXT_SERVER_NAME, sni_extension_data("example.com"))]
    j = parse_client_hello(build_client_hello([0xc02f], exts))
    assert j.sni_present is True
    assert j.server_name == "example.com"
    assert j.a.startswith("t12d")


def test_no_sni_extension_sets_i():
    j = parse_client_hello(build_client_hello([0xc02f], []))
    assert j.sni_present is False
    assert j.a.startswith("t12i")


# ── ALPN ─────────────────────────────────────────────────────────────


def test_alpn_h2_first_last():
    exts = [(EXT_ALPN, alpn_data([b"h2", b"http/1.1"]))]
    j = parse_client_hello(build_client_hello([0xc02f], exts))
    assert j.alpn == "h2"


def test_alpn_http11_takes_first_and_last():
    exts = [(EXT_ALPN, alpn_data([b"http/1.1"]))]
    j = parse_client_hello(build_client_hello([0xc02f], exts))
    assert j.alpn == "h1"


def test_no_alpn_extension_returns_00():
    j = parse_client_hello(build_client_hello([0xc02f], []))
    assert j.alpn == "00"


def test_alpn_non_printable_returns_99():
    """Per spec, non-ASCII / non-printable first ALPN protocol → '99'."""
    exts = [(EXT_ALPN, alpn_data([b"\xff\xfe"]))]
    j = parse_client_hello(build_client_hello([0xc02f], exts))
    assert j.alpn == "99"


# ── Counts ───────────────────────────────────────────────────────────


def test_cipher_count_caps_at_99():
    big = list(range(0x1300, 0x1300 + 150))   # 150 ciphers, plenty above 99
    j = parse_client_hello(build_client_hello(big))
    assert j.cipher_count == 150  # raw count preserved
    # 'a' layout: t (1) + tls (2) + sni (1) + cc (2) + ec (2) + alpn (2)
    # cc lives at offset 4..6
    assert j.a[4:6] == "99"


# ── Hash determinism + sensitivity ───────────────────────────────────


def test_same_inputs_same_hash():
    body = build_client_hello([0x1301, 0x1302])
    a = parse_client_hello(body)
    b = parse_client_hello(body)
    assert a.raw == b.raw


def test_one_cipher_diff_changes_b_hash():
    body1 = build_client_hello([0x1301, 0x1302, 0xc02f])
    body2 = build_client_hello([0x1301, 0x1302, 0xc030])
    a = parse_client_hello(body1)
    b = parse_client_hello(body2)
    assert a.b != b.b


def test_cipher_order_in_hello_does_not_change_b_hash():
    """Ciphers are sorted before hashing — order in the Hello is irrelevant."""
    body1 = build_client_hello([0x1301, 0x1302, 0xc02f])
    body2 = build_client_hello([0xc02f, 0x1302, 0x1301])
    a = parse_client_hello(body1)
    b = parse_client_hello(body2)
    assert a.b == b.b


def test_sigalg_order_changes_c_hash():
    """Signature algorithms are kept in declared order — order matters."""
    exts1 = [(EXT_SIGNATURE_ALGORITHMS, sigalgs_data([0x0403, 0x0804]))]
    exts2 = [(EXT_SIGNATURE_ALGORITHMS, sigalgs_data([0x0804, 0x0403]))]
    j1 = parse_client_hello(build_client_hello([0xc02f], exts1))
    j2 = parse_client_hello(build_client_hello([0xc02f], exts2))
    assert j1.c != j2.c


# ── SNI / ALPN excluded from extension hash ─────────────────────────


def test_sni_and_alpn_excluded_from_c_hash():
    """Adding SNI + ALPN must NOT change part c — they drive part a only."""
    exts_no_sni = [(EXT_SUPPORTED_VERSIONS, supported_versions_data([0x0304]))]
    exts_with_sni = [
        (EXT_SERVER_NAME, sni_extension_data("a.b")),
        (EXT_ALPN, alpn_data([b"h2"])),
        (EXT_SUPPORTED_VERSIONS, supported_versions_data([0x0304])),
    ]
    j1 = parse_client_hello(build_client_hello([0x1301], exts_no_sni))
    j2 = parse_client_hello(build_client_hello([0x1301], exts_with_sni))
    assert j1.c == j2.c


# ── Full-record + format ─────────────────────────────────────────────


def test_parse_full_tls_record_round_trips_to_body_parser():
    body = build_client_hello(
        [0x1301, 0x1302],
        [
            (EXT_SERVER_NAME, sni_extension_data("h.example")),
            (EXT_SUPPORTED_VERSIONS, supported_versions_data([0x0304])),
            (EXT_ALPN, alpn_data([b"h2"])),
            (EXT_SIGNATURE_ALGORITHMS, sigalgs_data([0x0403])),
        ],
    )
    j_body = parse_client_hello(body)
    j_record = parse_tls_record(wrap_in_tls_record(body))
    assert j_body.raw == j_record.raw
    assert JA4_REGEX.match(j_body.raw), j_body.raw


def test_find_client_hello_returns_none_on_non_handshake():
    assert find_client_hello(b"") is None
    assert find_client_hello(b"GET / HTTP/1.1\r\n") is None  # plain HTTP byte
    assert find_client_hello(b"\x14\x03\x01\x00\x01\x00") is None  # ChangeCipherSpec


def test_find_client_hello_handles_truncation_gracefully():
    body = build_client_hello([0x1301], [(EXT_SUPPORTED_VERSIONS, supported_versions_data([0x0304]))])
    record = wrap_in_tls_record(body)
    # Cut the record halfway through — should return None, not raise.
    assert find_client_hello(record[: len(record) // 2]) is None


# ── Realistic Chrome-like fingerprint ───────────────────────────────


def test_chrome_like_fingerprint_format_compliant():
    """A Hello shaped like real Chrome (TLS 1.3, GREASE, h2 ALPN) yields the
    canonical FoxIO-format string."""
    chrome_ciphers = [
        0x0a0a,       # GREASE
        0x1301, 0x1302, 0x1303,
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
        0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ]
    chrome_exts = [
        (0x1a1a, b""),                                                 # GREASE
        (EXT_SERVER_NAME, sni_extension_data("example.com")),
        (EXT_SUPPORTED_VERSIONS, supported_versions_data([0x0304, 0x0303])),
        (EXT_ALPN, alpn_data([b"h2", b"http/1.1"])),
        (EXT_SIGNATURE_ALGORITHMS, sigalgs_data([0x0403, 0x0804, 0x0401])),
        (0x0017, b""),  # extended_master_secret
        (0x0023, b""),  # session_ticket
        (0x000b, b"\x02\x00\x01"),  # ec_point_formats
        (0x000a, b"\x00\x04\x00\x1d\x00\x17"),  # supported_groups
    ]
    j = parse_client_hello(build_client_hello(chrome_ciphers, chrome_exts))
    assert j.tls_version == "13"
    assert j.sni_present is True
    assert j.alpn == "h2"
    assert j.cipher_count == 15  # GREASE filtered
    assert j.extension_count == 8
    assert JA4_REGEX.match(j.raw)
    # Each hash component is exactly 12 hex chars
    assert len(j.b) == 12 and all(c in "0123456789abcdef" for c in j.b)
    assert len(j.c) == 12 and all(c in "0123456789abcdef" for c in j.c)


# ── Truncation / malformed inputs ────────────────────────────────────


def test_too_short_body_raises():
    with pytest.raises(ValueError):
        parse_client_hello(b"\x03\x03" + b"\x00" * 5)


def test_record_with_wrong_content_type_raises():
    with pytest.raises(ValueError):
        parse_tls_record(b"\x17\x03\x03\x00\x05hello")


def test_record_with_handshake_other_than_client_hello_raises():
    # Server Hello (handshake_type=2)
    fake = b"\x02" + b"\x00\x00\x00"
    record = b"\x16\x03\x03" + struct.pack(">H", len(fake)) + fake
    with pytest.raises(ValueError):
        parse_tls_record(record)
