"""
ja4.py: pure-Python JA4 TLS Client Hello fingerprinting.

Implements the FoxIO JA4 spec (https://github.com/FoxIO-LLC/ja4) over raw
TLS handshake bytes. Stdlib-only: works wherever Python 3 runs, no scapy
required for the algorithm itself.

Output format::

    JA4 = {a}_{b}_{c}

with::

    a = {protocol}{tls_ver}{sni}{cc}{ec}{alpn}
        protocol  : 't' (TCP) or 'q' (QUIC). PCAP decoder hardcodes 't'.
        tls_ver   : '13' / '12' / '11' / '10' / 's3' / 's2' / '00'
        sni       : 'd' if SNI extension contains a domain, 'i' otherwise
        cc        : 2-digit count of non-GREASE ciphers (capped at 99)
        ec        : 2-digit count of non-GREASE extensions (capped at 99)
        alpn      : first + last char of the first ALPN protocol, '00' when
                    absent, '99' when first ALPN is non-ASCII.
    b = sha256(",".join(sorted(non-grease ciphers as 4-hex)))[:12]
    c = sha256(
            ",".join(sorted(non-grease extensions excluding 0x0000 SNI and
                            0x0010 ALPN, as 4-hex))
            + "_" +
            ",".join(sigalgs in declared order, as 4-hex)
        )[:12]

GREASE values per RFC 8701 (0x0a0a, 0x1a1a, ..., 0xfafa) are filtered from
the cipher and extension lists before counting / sorting / hashing; they
are random padding clients add to detect server bugs and must not affect
the fingerprint.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Optional

# GREASE values
# 0x0a0a, 0x1a1a, 0x2a2a, ..., 0xfafa
_GREASE_VALUES: frozenset[int] = frozenset(0x0a0a + 0x1010 * i for i in range(16))


def is_grease(value: int) -> bool:
    """True when `value` matches any RFC 8701 GREASE pattern."""
    return value in _GREASE_VALUES


# TLS extension type constants
EXT_SERVER_NAME = 0x0000          # SNI
EXT_SUPPORTED_VERSIONS = 0x002b   # TLS 1.3 detection
EXT_ALPN = 0x0010                 # ALPN list
EXT_SIGNATURE_ALGORITHMS = 0x000d # signature algorithms

_TLS_VERSION_MAP: dict[int, str] = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",
    0x0002: "s2",
}


def _format_tls_version(value: int) -> str:
    return _TLS_VERSION_MAP.get(value, "00")


# Result type


@dataclass
class JA4:
    """All JA4 fields plus the inputs used to derive them, for debugging."""
    raw: str            # full string e.g. "t13d1715h2_5b57614c22b0_3d5424432f57"
    a: str              # part 1
    b: str              # ciphers hash (12 hex chars)
    c: str              # extensions+sigalgs hash (12 hex chars)
    tls_version: str
    sni_present: bool
    server_name: Optional[str]
    alpn: str
    cipher_count: int
    extension_count: int
    ciphers: list[int] = field(default_factory=list)        # non-GREASE
    extensions: list[int] = field(default_factory=list)     # non-GREASE
    sigalgs: list[int] = field(default_factory=list)


# Buffer helpers (no external deps)


def _u8(buf: bytes, off: int) -> tuple[int, int]:
    if off + 1 > len(buf):
        raise ValueError("u8 out of range")
    return buf[off], off + 1


def _u16(buf: bytes, off: int) -> tuple[int, int]:
    if off + 2 > len(buf):
        raise ValueError("u16 out of range")
    return struct.unpack_from(">H", buf, off)[0], off + 2


def _slice(buf: bytes, off: int, length: int) -> tuple[bytes, int]:
    if length < 0 or off + length > len(buf):
        raise ValueError(f"slice out of range: off={off} len={length} buf={len(buf)}")
    return buf[off:off + length], off + length


# Core parser


def parse_client_hello(handshake_body: bytes) -> JA4:
    """Parse the Client Hello payload (the bytes following the 4-byte handshake
    type+length header inside a TLS handshake record) and return a JA4.

    Raises ValueError on truncated / malformed input.
    """
    if len(handshake_body) < 38:
        raise ValueError("client hello too short")

    off = 0
    legacy_version, off = _u16(handshake_body, off)
    _, off = _slice(handshake_body, off, 32)  # random
    sid_len, off = _u8(handshake_body, off)
    _, off = _slice(handshake_body, off, sid_len)

    cs_len, off = _u16(handshake_body, off)
    if cs_len % 2 != 0:
        raise ValueError("cipher suite length not multiple of 2")
    cs_bytes, off = _slice(handshake_body, off, cs_len)
    raw_ciphers = list(struct.unpack(f">{cs_len // 2}H", cs_bytes))
    ciphers = [c for c in raw_ciphers if not is_grease(c)]

    cm_len, off = _u8(handshake_body, off)
    _, off = _slice(handshake_body, off, cm_len)

    raw_extensions: list[int] = []
    ext_data_by_type: dict[int, bytes] = {}

    if off < len(handshake_body):
        ext_total_len, off = _u16(handshake_body, off)
        end_ext = off + ext_total_len
        if end_ext > len(handshake_body):
            raise ValueError("extension block overflows handshake")
        while off < end_ext:
            ext_type, off = _u16(handshake_body, off)
            ext_len, off = _u16(handshake_body, off)
            ext_payload, off = _slice(handshake_body, off, ext_len)
            raw_extensions.append(ext_type)
            ext_data_by_type[ext_type] = ext_payload

    extensions = [e for e in raw_extensions if not is_grease(e)]

    # TLS version: prefer the highest non-GREASE value advertised inside the
    # supported_versions extension (TLS 1.3 path); fall back to legacy_version.
    tls_version = _format_tls_version(legacy_version)
    if EXT_SUPPORTED_VERSIONS in ext_data_by_type:
        sv = ext_data_by_type[EXT_SUPPORTED_VERSIONS]
        if len(sv) >= 1:
            sv_len = sv[0]
            if 1 + sv_len <= len(sv) and sv_len % 2 == 0:
                best = 0
                for i in range(sv_len // 2):
                    v = struct.unpack_from(">H", sv, 1 + i * 2)[0]
                    if not is_grease(v) and v > best:
                        best = v
                if best:
                    tls_version = _format_tls_version(best)

    # SNI: present iff a server_name of type 0 (DNS) is included.
    sni_present = False
    server_name: Optional[str] = None
    if EXT_SERVER_NAME in ext_data_by_type:
        sn = ext_data_by_type[EXT_SERVER_NAME]
        if len(sn) >= 5:
            try:
                _list_len, soff = _u16(sn, 0)
                sn_type, soff = _u8(sn, soff)
                sn_len, soff = _u16(sn, soff)
                if sn_type == 0 and soff + sn_len <= len(sn):
                    server_name = sn[soff:soff + sn_len].decode("ascii", errors="replace")
                    sni_present = True
            except ValueError:
                pass

    # ALPN: first protocol's first + last printable ASCII char. "00" if absent,
    # "99" if first ALPN is non-ASCII.
    alpn_str = "00"
    if EXT_ALPN in ext_data_by_type:
        ap = ext_data_by_type[EXT_ALPN]
        if len(ap) >= 3:
            try:
                _list_len, soff = _u16(ap, 0)
                first_len, soff = _u8(ap, soff)
                if 0 < first_len and soff + first_len <= len(ap):
                    raw = ap[soff:soff + first_len]
                    try:
                        decoded = raw.decode("ascii")
                        # All chars printable? FoxIO uses isprintable check.
                        if decoded.isprintable() and len(decoded) >= 1:
                            alpn_str = (decoded[0] + decoded[-1]).lower()
                        else:
                            alpn_str = "99"
                    except UnicodeDecodeError:
                        alpn_str = "99"
            except ValueError:
                pass

    # Signature algorithms (declared order, no GREASE filter per FoxIO spec).
    sigalgs: list[int] = []
    if EXT_SIGNATURE_ALGORITHMS in ext_data_by_type:
        sd = ext_data_by_type[EXT_SIGNATURE_ALGORITHMS]
        if len(sd) >= 2:
            try:
                sa_len, soff = _u16(sd, 0)
                if sa_len % 2 == 0 and soff + sa_len <= len(sd):
                    for i in range(sa_len // 2):
                        sa = struct.unpack_from(">H", sd, soff + i * 2)[0]
                        sigalgs.append(sa)
            except ValueError:
                pass

    sni_flag = "d" if sni_present else "i"
    cc = min(99, len(ciphers))
    ec = min(99, len(extensions))
    a = f"t{tls_version}{sni_flag}{cc:02d}{ec:02d}{alpn_str}"

    sorted_ciphers = sorted(ciphers)
    cipher_str = ",".join(f"{c:04x}" for c in sorted_ciphers)
    b = hashlib.sha256(cipher_str.encode("ascii")).hexdigest()[:12]

    # Extensions hashed: sorted, GREASE filtered, EXCLUDING SNI (0x0000) and
    # ALPN (0x0010); those drive part `a` instead.
    ext_for_hash = sorted(e for e in extensions if e not in (EXT_SERVER_NAME, EXT_ALPN))
    ext_str = ",".join(f"{e:04x}" for e in ext_for_hash)
    sa_str = ",".join(f"{s:04x}" for s in sigalgs)
    c = hashlib.sha256(f"{ext_str}_{sa_str}".encode("ascii")).hexdigest()[:12]

    return JA4(
        raw=f"{a}_{b}_{c}",
        a=a, b=b, c=c,
        tls_version=tls_version,
        sni_present=sni_present,
        server_name=server_name,
        alpn=alpn_str,
        cipher_count=len(ciphers),
        extension_count=len(extensions),
        ciphers=ciphers,
        extensions=extensions,
        sigalgs=sigalgs,
    )


def parse_tls_record(record_bytes: bytes) -> JA4:
    """Parse a full TLS record carrying a Client Hello.

    Layout::

        | content_type=22 (1) | version (2) | length (2) | handshake (length) |

    Inside the handshake::

        | type=1 (1) | length (3) | client_hello body (length) |
    """
    if len(record_bytes) < 5:
        raise ValueError("tls record too short")
    if record_bytes[0] != 22:
        raise ValueError(f"not a handshake record (content_type={record_bytes[0]})")
    record_len = struct.unpack_from(">H", record_bytes, 3)[0]
    if 5 + record_len > len(record_bytes):
        raise ValueError(f"tls record truncated (len={record_len}, buf={len(record_bytes) - 5})")
    handshake = record_bytes[5:5 + record_len]
    if len(handshake) < 4:
        raise ValueError("handshake too short")
    if handshake[0] != 1:
        raise ValueError(f"not a client hello (handshake_type={handshake[0]})")
    body_len = (handshake[1] << 16) | (handshake[2] << 8) | handshake[3]
    if 4 + body_len > len(handshake):
        raise ValueError(
            f"client hello body truncated (declared={body_len}, available={len(handshake) - 4})"
        )
    return parse_client_hello(handshake[4:4 + body_len])


def find_client_hello(payload: bytes) -> Optional[JA4]:
    """Best-effort wrapper around `parse_tls_record` for raw TCP payloads.

    Returns None when the payload doesn't start with a TLS handshake record
    or any structural check fails; callers can scan through batches without
    catching exceptions per packet.
    """
    if not payload or len(payload) < 5 or payload[0] != 22:
        return None
    try:
        return parse_tls_record(payload)
    except (ValueError, IndexError, struct.error):
        return None


__all__ = [
    "JA4",
    "parse_client_hello",
    "parse_tls_record",
    "find_client_hello",
    "is_grease",
    "EXT_SERVER_NAME",
    "EXT_SUPPORTED_VERSIONS",
    "EXT_ALPN",
    "EXT_SIGNATURE_ALGORITHMS",
]
