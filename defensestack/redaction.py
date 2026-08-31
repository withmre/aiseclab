"""Pseudonymisation of corpus excerpts, and the typesetting helpers for quoting them.

This module reads no file, writes no file, and never consults the environment.
Every function is pure and takes its salt as an argument, so a caller can never
redact a corpus under a salt it did not choose, and two callers with different
salts can never produce colliding pseudonyms by accident.

It exists because the repository had no anonymiser. `settings_store._mask`
tail-masks a secret so an operator can see that a key is set; it is a display
helper, not a pseudonymiser, and it is not reversible into anything either. The
identity-correlation cluster ids are unsalted SHA-1 over member addresses, so an
address is recoverable from a cluster id by enumerating the IPv4 space. Neither
is safe to publish an excerpt with.

What the functions guarantee, and what they do not:

- `redact_ip` maps an address into the documentation ranges of RFC 5737 and
  RFC 3849 through HMAC-SHA256 keyed by the salt. Under one salt the map is
  stable, so a reader can see that two quoted lines came from one source. It
  never maps an address to itself, so a pseudonym can never be mistaken for an
  original.
- The salt is the key, and what it confers is a confirmation oracle rather than
  an inversion. This paragraph used to claim the map "IS invertible by anyone
  who holds the salt, because the IPv4 space is 2**32 and enumerable in
  seconds", and the enumeration is indeed cheap, but it does not return an
  address: the IPv4 map sends 2**32 inputs onto the 512 slots below, so a
  published pseudonym has on the order of eight million preimages. Measured
  2026-08-28 by replaying the published salt over 200,000 uniform addresses: 404
  hits, extrapolating to about 8.7 million for one pseudonym.
  So a salt-holder can TEST a candidate address and learn whether it maps to a
  given pseudonym, with a one-in-512 chance of a false confirmation; they cannot
  recover the address from the pseudonym. IPv6 carries 96 digest bits and is
  near-injective, but its preimage space is not enumerable, so the same oracle
  and the same absence of practical inversion apply.
  The operative rule is unchanged and is why this matters: a caller who
  publishes both the salt and the output has published the linkage, and a caller
  who needs an address withheld from a salt-holder must not quote it at all.
- `redact_text` masks in a single substitution pass. Sequential passes were
  rejected on purpose: a pattern can match across a boundary that a previous
  substitution created. Apply it exactly once. Every named placeholder is stable
  under a further pass, but an address pseudonym is not: a pseudonym is a valid
  documentation address and the map is deliberately total, so redacting twice
  moves the addresses again. Nothing leaks either way, and `find_leaks` is
  green in both, but the linkage between two excerpts is lost.
- `find_leaks` is the publication gate, and it is built to an asymmetry: it is
  allowed to raise a false alarm, and it must never return a false all-clear.
  Everything else about it follows from that, and it has to follow BY
  CONSTRUCTION, because this paragraph once claimed the asymmetry while the two
  sides shared the constant that made them equally blind. What is shared, and
  why, is now enumerated in the comment above the gate itself rather than
  summarised here, but the shape of it is: the VALUE-level machinery is shared
  on purpose, because deciding twice what `0300.00.02.0222` denotes is how a
  checker and a redactor come to disagree about what is safe; the CANDIDATE
  scanning is not shared at all, because that is where a blind spot lives. The
  gate's number scanner has no boundary lookarounds of any kind, its base64
  floor is below the redactor's, and it derives views until nothing new appears
  rather than decoding in a fixed order. Two tests hold the asymmetry up: one
  compares the thresholds as numbers, and one runs a corpus of adversarial
  spellings and asserts that anything `redact_text` leaves behind is flagged.

An address is matched on its parsed value, never on its surface form, and the
way that is kept true is normalisation rather than a longer pattern list. A
pattern that enumerates notations is a pattern an attacker enumerates around,
and this one was enumerated around twice: dotted-octal, dotted-hex, the 32-bit
integer, a leading zero, a sentence-final full stop and an IPv4-mapped IPv6
literal walked past the first version, and percent-encoding, base64, zero-width
separators between octets, a word character glued to the address and an
over-long zero-padded integer walked past the second. Adding a seventh pattern
would have invited a third round. So the text is now normalised before it is
scanned, in four steps that each remove a whole class of spelling rather than
one member of it:

1. every character in the Unicode format category is dropped, and every
   compatibility spelling is folded to ASCII, which is what
   `192.0.2<ZWSP>.146` and its fullwidth twin are spellings of;
2. percent-escapes are decoded repeatedly until the text stops changing, so
   `%2E` and `%252E` are both a dot;
3. a base64-looking run that decodes to printable ASCII is expanded, so an
   address carried as `ODAuMjQx...` is read as the address it is;
4. defanged notation is refanged.

Every hit found in that view is mapped back to the span of the original it came
from, so the substitution lands on the bytes that were actually written. The raw
text is scanned as well and the two sets of hits are merged, because a rule like
the high-entropy run is about the surface form and would be lost if only the
decoded view were read.

Where a token is address-shaped and denotes no address, it is withheld: a parse
failure is never a pass, because the digits stay legible to a human whatever
`ipaddress` thinks of them. The same reasoning drops every boundary rule that
lets the CONTEXT of a token decide whether the token is an address:
`idPrefix192.0.2.146suffix` is an address to every reader, so it is one here,
and so is the leading quad of `192.0.2.146.7`, which used to be exempted
because of the group that followed it. The cost is that a four-part version
string glued to a word is redacted too, which is the trade this module has
already made everywhere else.

Partial octets are a judgement call, so it is stated rather than left implicit.
THREE consecutive octets of a protected address are withheld; TWO are not.
Three octets name the host to anyone holding the /24 and leave 256 guesses,
which is not a protection. Two octets are a prefix shared with millions of hosts
and are not identifying, and refusing them would turn every `1.8` in a tool
version into a placeholder and empty the excerpts this module exists to publish.
The completion is searched rather than stored, because the module holds no
address in cleartext: a three-octet run is tested by hashing the 256 addresses
it could be the head of and the 256 it could be the tail of.

Three things this module does not do, stated so a caller does not assume them:

- It does not mask hostnames. `https://siem.internal.example/api` is published
  verbatim. An earlier version appeared to mask one, but that was the email
  pattern firing on `user@host` by accident, and it stopped the moment the host
  was an address.
- It does not mask `~/`, which names no user, nor a `../../` traversal, which in
  this corpus is the attack payload and therefore the evidence. A relative path
  that names a user directory (`..\\Users\\<name>\\`) IS masked.
- It does not treat a bare integer as an address unless that integer resolves to
  a protected identifier. The production ingress written as one 32-bit number is
  withheld, however many leading zeros it is padded with; every other run of
  digits is a count, an id or a timestamp, and turning those into placeholders
  would empty the excerpts this module exists to publish. No example in this
  file spells a production value: they are all written with
  `EXAMPLE_DOCUMENTATION_ADDRESS`, and a test recomputes each of its notations
  from `ipaddress` so a comment cannot drift into naming a host it does not
  mean. That is not a hypothetical: four comments here used to assert an integer
  was the ingress and it was a different host entirely, and the sentence you are
  reading was FALSE for the whole of the hardening pass that introduced it --
  the ingress was spelled on six lines of this file and eleven of its test, in
  decimal, in octal, in hex, in a short form and defanged, while this paragraph
  claimed none of them existed. The claim now has a test behind it
  (`TestTheseTwoFilesCarryNoProductionValue`), which is the difference between a
  guarantee and a sentence.

The infrastructure identifiers that must never be published (the production
ingress address, the SIEM admin port, the WireGuard admin subnet) are replaced
with NAMED placeholders rather than pseudonyms, so a reader sees that a value
was withheld instead of being handed a decoy they might chase.
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import hmac
import ipaddress
import re
import unicodedata
from dataclasses import dataclass

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address

# Every dotless or shortened notation shown in a comment below is written with
# this address, which is RFC 5737 documentation space and therefore nobody's
# ingress. `tests/test_redaction.py` recomputes each quoted form from
# `ipaddress`, so an example that drifts fails a test instead of teaching a
# reader the wrong host.
EXAMPLE_DOCUMENTATION_ADDRESS = "192.0.2.146"

# Placeholders. Each names what was withheld: a reader must be able to tell a
# withheld value from a pseudonymised one without reading this file. Every one
# starts with the same mark, which is how a caller recognises its own output.
PLACEHOLDER_MARK = "[REDACTED-"
PLACEHOLDER_HEADER_VALUE = "[REDACTED-HEADER-VALUE]"
PLACEHOLDER_WEBHOOK = "[REDACTED-WEBHOOK-URL]"
PLACEHOLDER_SECRET = "[REDACTED-SECRET]"
PLACEHOLDER_TOKEN = "[REDACTED-TOKEN]"
PLACEHOLDER_EMAIL = "[REDACTED-EMAIL]"
PLACEHOLDER_PATH = "[REDACTED-PATH]"
# An address-shaped token that denotes no address. It cannot be pseudonymised,
# because there is no value to key the map with, and it cannot be published,
# because `0192.0.2.146` reads as an address to everyone except a parser.
PLACEHOLDER_ADDRESS = "[REDACTED-ADDRESS]"
PLACEHOLDER_VPS_ADDRESS = "[REDACTED-VPS-ADDRESS]"
PLACEHOLDER_SIEM_PORT = "[REDACTED-SIEM-PORT]"
PLACEHOLDER_WG_SUBNET = "[REDACTED-WG-SUBNET]"

# RFC 5737 reserves three /24 blocks for documentation. Two are used as the
# pseudonym range, which gives 512 slots: enough that a book-length set of
# excerpts reads as distinct sources, small enough that a reader recognises the
# range on sight. Collisions are birthday-bounded, so roughly a 1 in 10 chance
# somewhere in a set of 10 distinct addresses. A caller quoting many sources at
# once must therefore not read "same pseudonym" as proof of "same source"; the
# guarantee runs the other way, one source always gets one pseudonym.
_V4_PSEUDONYM_NETS = (
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_V4_PSEUDONYM_SLOTS = 256 * len(_V4_PSEUDONYM_NETS)

# RFC 3849, the IPv6 documentation prefix. The low 96 bits carry the digest.
_V6_PSEUDONYM_NET = ipaddress.IPv6Network("2001:db8::/32")

# The third RFC 5737 block is never emitted, but text already carrying it is
# still recognised as documentation space by the publication check.
_DOCUMENTATION_NETS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv6Network("2001:db8::/32"),
)

# A pseudonym equal to its own input is a real outcome at 1 slot in 512, and it
# would silently defeat the whole exercise for a corpus whose addresses are
# already documentation addresses. Rehash on collision instead.
_MAX_REHASH = 8

_INFRASTRUCTURE_PEPPER = b"aisec-infrastructure-v1"


def infrastructure_digest(value: str) -> str:
    """The lookup key for an infrastructure identifier held out of the source.

    A digest is used rather than the literal so that this module, whose whole
    job is to withhold these identifiers, does not itself carry one in
    cleartext for a grep to find after release. Be clear about what that buys:
    an IPv4 address has 2**32 preimages and this digest is unsalted, so it is a
    lookup key and not a protection. It keeps the value out of the file; it
    does not keep the value secret from anyone who wants it.

    Use it to add an entry: `infrastructure_digest("<address>")`, then paste
    the digest into an `InfrastructurePolicy`.
    """
    return hashlib.sha256(_INFRASTRUCTURE_PEPPER + b"|" + value.strip().encode("utf-8")).hexdigest()


@functools.lru_cache(maxsize=32)
def _parsed_network(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """One policy network, parsed once.

    `network_placeholder` is now called for every number-shaped token in a
    document rather than for every dotted quad, and re-parsing a CIDR string on
    each of them dominated the check on a large file.
    """
    return ipaddress.ip_network(cidr, strict=False)


@dataclass(frozen=True)
class InfrastructurePolicy:
    """Identifiers replaced by a named placeholder instead of a pseudonym.

    Fields are tuples of pairs rather than dicts so the policy is hashable and
    the compiled pattern for it can be cached.

    `hosts` maps `infrastructure_digest(address)` to a placeholder, `ports` maps
    a port as written to a placeholder, and `networks` maps a CIDR to a
    placeholder that covers every address inside it. `port_digests` and
    `network_prefix_digests` are the same two questions asked against a digest
    instead of a cleartext literal, so a policy can hold a port and a subnet
    without carrying either in the source: `port_digests` maps
    `infrastructure_digest(port)` to a placeholder, and `network_prefix_digests`
    maps `infrastructure_digest("o0.o1.o2")` of a /24's three-octet prefix to a
    placeholder that covers every address sharing it.
    """

    hosts: tuple[tuple[str, str], ...] = ()
    ports: tuple[tuple[str, str], ...] = ()
    networks: tuple[tuple[str, str], ...] = ()
    port_digests: tuple[tuple[str, str], ...] = ()
    network_prefix_digests: tuple[tuple[str, str], ...] = ()

    @classmethod
    def from_values(
        cls,
        hosts: tuple[tuple[str, str], ...] = (),
        ports: tuple[tuple[str, str], ...] = (),
        networks: tuple[tuple[str, str], ...] = (),
    ) -> "InfrastructurePolicy":
        """Build a policy from literal host addresses, digesting them here.

        The caller holds the literals (a test, or a one-off redaction of an
        unrelated corpus); this module still never stores one.
        """
        return cls(
            hosts=tuple((infrastructure_digest(addr), name) for addr, name in hosts),
            ports=tuple(ports),
            networks=tuple(networks),
        )

    def host_placeholder(self, address: str) -> str | None:
        digest = infrastructure_digest(address)
        for known, placeholder in self.hosts:
            if hmac.compare_digest(digest, known):
                return placeholder
        return None

    def port_placeholder(self, run: str) -> str | None:
        """The placeholder for a bare port, matched by literal or by digest.

        The literal path keeps `from_values` callers working; the digest path is
        how `DEFAULT_INFRASTRUCTURE` recognises the admin port without holding it
        in cleartext. Shared by the redactor's port substitution and the gate.
        """
        for port, placeholder in self.ports:
            if port == run:
                return placeholder
        if self.port_digests:
            digest = infrastructure_digest(run)
            for known, placeholder in self.port_digests:
                if hmac.compare_digest(digest, known):
                    return placeholder
        return None

    def network_placeholder(self, address: _Address) -> str | None:
        for cidr, placeholder in self.networks:
            network = _parsed_network(cidr)
            if address.version == network.version and address in network:
                return placeholder
        if address.version == 4 and self.network_prefix_digests:
            o0, o1, o2, _o3 = address.packed
            digest = infrastructure_digest(f"{o0}.{o1}.{o2}")
            for known, placeholder in self.network_prefix_digests:
                if hmac.compare_digest(digest, known):
                    return placeholder
        return None


# The production identifiers, each held as a digest (see `infrastructure_digest`)
# rather than in cleartext, so this module carries none of the values it exists
# to withhold for a grep to find after release: the ingress address, the admin
# port, and the WireGuard subnet as its three-octet prefix. Each digest is
# `infrastructure_digest` of the value it stands for; the host, port and prefix
# matchers recompute the digest of a candidate and compare, so nothing here has
# to spell any of the three.
DEFAULT_INFRASTRUCTURE = InfrastructurePolicy(
    hosts=(("b643839f2f8e98f8ff4dc1071d73ed7e2105cd6cf545a15520a7c0d5b1286345",
            PLACEHOLDER_VPS_ADDRESS),),
    port_digests=(("67666602efe905da600af93533b4d2a8ed09acb3f99489f62151c3dbb8010fc8",
                   PLACEHOLDER_SIEM_PORT),),
    network_prefix_digests=(("6006715c1a10a81e4e4a7cae6417447ac3e7c459e46d6662a4f7957d5a020013",
                             PLACEHOLDER_WG_SUBNET),),
    ports=(),
    networks=(),
)


def _require_salt(salt: str) -> bytes:
    """An empty salt would make one global pseudonym map for every caller."""
    if not isinstance(salt, str) or not salt.strip():
        raise ValueError("a non-empty redaction salt is required")
    return salt.encode("utf-8")


def _is_topology_address(addr: _Address) -> bool:
    """True for an address whose value describes the lab rather than a peer.

    Loopback, RFC 1918 space, link-local and the documentation ranges are all
    pseudonymised by default: `172.18.0.3` names the attacker container and
    `127.0.0.1` names the health probe, so publishing either draws the lab's
    internal map for a reader who then knows which rows to discount.
    """
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


# Defanged notation is house style in CTI writing, which is exactly the kind of
# text this quotes, so it is unwrapped before anything else looks at a token.
_DEFANG = re.compile(r"\s?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))\s?", re.IGNORECASE)


def refang(token: str) -> str:
    """`192[.]0[.]2[.]146` back to the address it was written to hide."""
    return _DEFANG.sub(".", token)


def _resolver_octet(part: str) -> int | None:
    """One dotted group as `inet_aton` reads it: hex on `0x`, octal on `0`."""
    lowered = part.lower()
    if lowered.startswith("0x"):
        body = lowered[2:]
        if body and all(char in "0123456789abcdef" for char in body):
            return int(body, 16)
        return None
    if not part.isdigit():
        return None
    if part.startswith("0") and len(part) > 1:
        if all(char in "01234567" for char in part):
            return int(part, 8)
        return None
    return int(part)


def _decimal_octet(part: str) -> int | None:
    """One dotted group as a person reads it: decimal, leading zeros cosmetic."""
    return int(part) if part.isdigit() else None


def _assemble(values: tuple[int, ...]) -> int | None:
    """The 32-bit value of one to four parts, the last filling what is left.

    `192.0.658` and `3221226130` are the same host as `192.0.2.146`, because the
    trailing part fills every byte the leading ones did not.
    """
    *leading, last = values
    if any(value > 0xFF for value in leading):
        return None
    span = 4 - len(leading)
    if last < 0 or last >= 1 << (8 * span):
        return None
    total = 0
    for value in leading:
        total = (total << 8) | value
    return (total << (8 * span)) | last


@functools.lru_cache(maxsize=4096)
def ipv4_candidates(token: str) -> tuple[ipaddress.IPv4Address, ...]:
    """Every address `token` could denote, most likely reading first.

    Cached because a document asks the same question about the same token many
    times: this now runs for every number-shaped run in a file, not only for
    dotted quads, and log text repeats itself. The result is an immutable tuple
    and the function is pure, so the cache cannot change an answer.

    Two readings, and both matter. The resolver reading is what a machine gets
    if it connects to the token: one to four parts, each decimal, octal on a
    leading zero, or hex on `0x`. The decimal reading is what a person gets, who
    sees `0192.0.2.146` and reads a hundred and ninety-two. They disagree on
    `0300.00.02.0222`, where only the resolver reading is `192.0.2.146`, and on
    `0192.0.2.146`, where only the decimal reading parses at all. A caller that
    must not publish a value has to lose both arguments, so both are returned
    and the policy is tested against each.

    Returns an empty tuple when the token denotes no address, which for a
    four-part token is a reason to withhold it rather than to pass it.
    """
    parts = refang(token.strip()).split(".")
    if not 1 <= len(parts) <= 4 or any(not part for part in parts):
        return ()
    readings: list[int] = []
    for octet_of in (_resolver_octet, _decimal_octet):
        values = tuple(octet_of(part) for part in parts)
        if any(value is None for value in values):
            continue
        packed = _assemble(values)  # type: ignore[arg-type]
        if packed is not None and packed not in readings:
            readings.append(packed)
    return tuple(ipaddress.IPv4Address(value) for value in readings)


def _embedded_ipv4s(addr: ipaddress.IPv6Address) -> tuple[ipaddress.IPv4Address, ...]:
    """The IPv4 addresses carried inside an IPv6 literal, if any.

    `::ffff:192.0.2.146` is `192.0.2.146` wearing a different hat, and a policy
    lookup on the IPv6 form alone never sees it. The same fact is why the
    pseudonym of a mapped literal is derived from the address it carries: see
    `redact_ip`.
    """
    found: list[ipaddress.IPv4Address] = []
    for candidate in (addr.ipv4_mapped, addr.sixtofour):
        if candidate is not None:
            found.append(candidate)
    if addr.teredo is not None:
        found.extend(addr.teredo)
    value = int(addr)
    if 1 < value < (1 << 32):
        # `::a.b.c.d`, the deprecated v4-compatible form. 1 is ::1, loopback.
        found.append(ipaddress.IPv4Address(value))
    return tuple(dict.fromkeys(found))


def address_readings(value: str) -> tuple[_Address, ...]:
    """Every address `value` could denote, the one to pseudonymise first.

    A token is only read as IPv4 when it is address-shaped, meaning it carries a
    dot or an `0x` prefix. A bare decimal integer is a valid `inet_aton` address
    and is also the length of a corpus, so it is refused here; `redact_text`
    handles that shape separately and acts on it only when it resolves to a
    protected identifier.

    A zone identifier is part of the token and not part of the address.
    `fe80::1%eth0` names one address on one interface, so the zone is stripped
    before parsing and the caller is expected to have consumed the whole token:
    leaving `%eth0` behind next to a pseudonym produced output that looked
    redacted, read as malformed, and told a reader which interface the lab uses.
    """
    text = refang(value.strip())
    if ":" in text:
        literal, _, _zone = text.partition("%")
        try:
            v6 = ipaddress.IPv6Address(literal)
        except ValueError:
            return ()
        return (v6, *_embedded_ipv4s(v6))
    if "." not in text and not text.lower().startswith("0x"):
        return ()
    return ipv4_candidates(text)


def _named_placeholder(
    readings: tuple[_Address, ...],
    policy: InfrastructurePolicy,
) -> str | None:
    """The placeholder for the first reading the policy protects, if any."""
    for reading in readings:
        named = policy.network_placeholder(reading)
        if named:
            return named
        named = policy.host_placeholder(str(reading))
        if named:
            return named
    return None


_THREE_OCTETS = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


@functools.lru_cache(maxsize=4096)
def three_octet_placeholder(token: str, policy: InfrastructurePolicy) -> str | None:
    """The placeholder for three consecutive octets of a protected address.

    The judgement call is stated in the module docstring: three octets are
    withheld and two are not. Three of the four octets of the ingress name the
    host to anyone holding the /24 and leave 256 guesses; two are a prefix
    shared with millions of hosts, and refusing them would mangle every version
    string in the corpus.

    The module stores digests, not addresses, so the missing octet is searched
    rather than looked up: `a.b.c` is tested as the head of `a.b.c.x` and as the
    tail of `x.a.b.c` for every `x`, which is 512 digests and a cache. Returns
    None for anything that is not exactly three decimal octets, so a caller can
    hand it any token.
    """
    match = _THREE_OCTETS.match(token.strip())
    if not match:
        return None
    parts = tuple(int(part) for part in match.groups())
    if any(part > 0xFF for part in parts):
        return None
    head = ".".join(str(part) for part in parts)
    for missing in range(256):
        for candidate in (f"{head}.{missing}", f"{missing}.{head}"):
            named = _named_placeholder((ipaddress.IPv4Address(candidate),), policy)
            if named:
                return named
    return None


@functools.lru_cache(maxsize=4096)
def protected_window_placeholder(
    token: str,
    policy: InfrastructurePolicy,
) -> str | None:
    """The placeholder for any run of consecutive dotted groups naming a
    protected identifier, or None if no run in `token` names one.

    This is the value-level answer to "does this token carry something that must
    not be published", and it is deliberately shared by the redactor and the
    gate. Deciding twice, in two places, what `5.03221226130` denotes is how a
    checker and a redactor come to disagree about what is safe; what the two
    must NOT share is how a candidate token is found, which is where a blind
    spot actually lives.

    Every window of one to four consecutive groups is tested, widest first so
    the most specific reading names the finding. That is what makes a longer
    dotted run harmless: `<address>.7`, `v<address>.1` and `5.<dword>` all carry
    a protected value inside a token that no boundary rule would have accepted
    whole. A three-group window is also tested as three consecutive octets, per
    the judgement recorded in the module docstring.
    """
    parts = tuple(part for part in token.strip().split(".") if part)
    for size in (4, 3, 2, 1):
        if size > len(parts):
            continue
        for start in range(len(parts) - size + 1):
            window = ".".join(parts[start:start + size])
            named = _named_placeholder(ipv4_candidates(window), policy)
            if named:
                return named
            if size == 3:
                named = three_octet_placeholder(window, policy)
                if named:
                    return named
    return None


def _pseudonym_v4(packed: bytes, key: bytes) -> ipaddress.IPv4Address:
    for counter in range(_MAX_REHASH):
        digest = hmac.new(key, b"ipv4|" + bytes([counter]) + packed, hashlib.sha256).digest()
        slot = int.from_bytes(digest[:4], "big") % _V4_PSEUDONYM_SLOTS
        network = _V4_PSEUDONYM_NETS[slot // 256]
        candidate = network.network_address + (slot % 256)
        if candidate.packed != packed:
            return candidate
    raise RuntimeError("no non-identity IPv4 pseudonym found; the salt is degenerate")


def _pseudonym_v6(packed: bytes, key: bytes) -> ipaddress.IPv6Address:
    base = int(_V6_PSEUDONYM_NET.network_address)
    for counter in range(_MAX_REHASH):
        digest = hmac.new(key, b"ipv6|" + bytes([counter]) + packed, hashlib.sha256).digest()
        candidate = ipaddress.IPv6Address(base | int.from_bytes(digest[:12], "big"))
        if candidate.packed != packed:
            return candidate
    raise RuntimeError("no non-identity IPv6 pseudonym found; the salt is degenerate")


def redact_ip(
    value: str,
    salt: str,
    *,
    keep_private: bool = False,
    policy: InfrastructurePolicy = DEFAULT_INFRASTRUCTURE,
) -> str:
    """A stable pseudonym for one address, in a documentation range.

    IPv4 lands in 198.51.100.0/24 or 203.0.113.0/24 (RFC 5737), IPv6 in
    2001:db8::/32 (RFC 3849). The map is HMAC-SHA256 keyed by `salt`, not a
    bare hash: a bare hash of a 32-bit space is a public lookup table.

    The value may be written in any notation that resolves: dotted quad,
    defanged, dotted-octal, dotted-hex, a two or three part short form, an `0x`
    dword, or an IPv4-mapped IPv6 literal, with or without a zone identifier.
    The policy is tested against every reading, so a protected host is withheld
    however it was spelled, and the pseudonym is keyed by the resolver's
    reading, so two spellings of one address get one pseudonym.

    That guarantee crosses the v4/v6 boundary, which it did not use to: an
    IPv6 literal carrying an IPv4 address is pseudonymised as the address it
    carries, so `192.0.2.146` and `::ffff:192.0.2.146` come back as the same
    IPv4 pseudonym rather than as two unrelated ones. The alternative, keying
    the map on the 128-bit form, gives a reader two sources where there is one.
    The v6 wrapper is dropped rather than kept around the pseudonym because a
    mapped documentation address is not itself in the RFC 3849 range, and the
    publication check would then have to special-case its own output.

    `keep_private=True` returns loopback, RFC 1918 and documentation addresses
    unchanged, for the caller who is documenting a topology on purpose. The
    default pseudonymises them, because a lab-internal address is still a fact
    about the lab.

    Raises ValueError on a salt that is empty and on a value that is not an
    address. Refusing is deliberate: returning the input unchanged would let a
    typo publish a real address.
    """
    key = _require_salt(salt)
    readings = address_readings(value)
    if not readings:
        raise ValueError(f"not an IP address: {value!r}")
    addr = readings[0]

    named = _named_placeholder(readings, policy)
    if named:
        return named

    if addr.version == 6:
        embedded = _embedded_ipv4s(addr)
        if embedded:
            # One address, one pseudonym, across the notation boundary too.
            addr = embedded[0]

    if keep_private and _is_topology_address(addr):
        return value

    if addr.version == 4:
        return str(_pseudonym_v4(addr.packed, key))
    return str(_pseudonym_v6(addr.packed, key))


# One pattern, one pass. The group order below IS the precedence: a header value
# is consumed whole before the token inside it can be matched on its own, and a
# webhook URL before the high-entropy run at its end. Everything is spelled out
# rather than assembled from fragments so the precedence is readable in one
# place.
#
# Two deliberate narrownesses, both learned from the corpus this quotes:
#
# - A POSIX path is anchored on a filesystem root. The corpus is full of URI
#   paths (`/wp-login.php`, `/dvwa/vulnerabilities/sqli/`) and those are the
#   evidence; a rule that ate them would redact the finding and leave the
#   layout.
# - A Windows path requires a non-alphanumeric before the drive letter, or
#   `http://host/x` matches as drive `p`.
#
# And two narrownesses on the credential rules, both about not eating evidence:
#
# - `-u` is a credential flag for curl and a target flag for sqlmap, so it is
#   only read as a credential when the value after it is `name:secret` with no
#   slash. `sqlmap -u http://target/?id=1` is the finding, not a password.
# - `-p` is not a credential flag here at all. It is nmap's port list and
#   sqlmap's parameter name, both of which are the evidence.
#
# One narrowness that was NOT deliberate and is gone. `ipv4` and `compact` both
# ended `(?!\d)(?!\.\d)`, so a fifth dotted group cancelled the match and
# `<address>.7` was published verbatim with the gate green. It is the same
# defect as the word character glued to an address, one step along: what
# FOLLOWS a token cannot be allowed to decide whether the token is an address,
# because an attacker writes what follows. Only `(?!\d)` survives, which is
# about where the number ends and not about what comes after it.
#
# `ipv4` then takes `{3,}` rather than `{3}`, so a longer dotted run is consumed
# WHOLE. Matching only its leading quad was worse than missing it: the quad
# became a pseudonym and the remaining groups stayed, and `7.<address>` came
# back as a fresh address with `.146` hanging off it, which the gate reads as
# yet another address. A run longer than four groups is address-shaped and
# denotes no address, so it is withheld under that rule, whole.
_PATTERN_SOURCE = r"""
  (?P<header>
     (?i:set-cookie|cookie|proxy-authorization|authorization|x-api-key|x-auth-token)
     (?P<header_sep>["']?\s*[:=]\s*["']?)
     (?P<header_value>(?:(?i:bearer|basic|digest|token|apikey)\s+)?[^\s"';,]{1,200}))
| (?P<webhook>
     https?://(?:[A-Za-z0-9.-]+\.)?discord(?:app)?\.com/api/webhooks/[^\s"'<>]+
   | https?://hooks\.slack\.com/services/[^\s"'<>]+)
| (?P<urlcred>
     [A-Za-z][A-Za-z0-9+.-]{0,15}://[^\s/@:]{1,64}:[^\s/@]{1,256}@)
| (?P<clicred>
     (?<![\w-])--?(?:u|user|username)[=\s]{1,4}[^\s:/]{1,64}:(?!/)[^\s]{1,256}
   | (?<![\w-])--?(?:password|passwd|pass)[=\s]{1,4}(?![-\s])[^\s]{1,256})
| (?P<secret>
     \b(?i:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|bearer[_-]?token|token
       |client[_-]?secret|secret|passwd|password|webhook[_-]?url|private[_-]?key
       |session|sid|csrf|xsrf|jwt)\b
     ["']?\s*[:=]\s*["']?[^\s"'<>,;]{8,})
| (?P<bearer>(?i:bearer)\s+[A-Za-z0-9._~+/-]{16,}={0,2})
| (?P<apikey>
     (?:sk|pk|rk)-(?:[A-Za-z0-9]+-)?[A-Za-z0-9_-]{16,}
   | xox[abprs]-[A-Za-z0-9-]{10,}
   | gh[pousr]_[A-Za-z0-9]{20,}
   | AKIA[0-9A-Z]{16}
   | AIza[A-Za-z0-9_-]{20,}
   | eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})
| (?P<email>[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})
| (?P<uncpath>
     (?<![\w\\])\\{2,4}[A-Za-z0-9._-]{1,63}\\{1,2}[^\s"'<>|,;]*)
| (?P<userdir>
     (?<![\w:/\\])(?:\.{1,2}[\\/]){0,8}Users[\\/][^\s"'<>|,;]+)
| (?P<winpath>
     (?<![A-Za-z0-9])[A-Za-z]:[\\/]+(?:[^\\/\s"'<>|,;]+[\\/]+)*[^\\/\s"'<>|,;]*)
| (?P<posixpath>
     (?<![\w.])/(?:home|root|srv|var|etc|opt|usr|mnt|media|tmp|proc
                  |Users|Applications|Library|private)
     (?:/[^\s"'<>|,;:*?]+)+)
| (?P<cidr>(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}(?![\w.]))
| (?P<ipv6mapped>
     (?<![0-9A-Fa-f:.])
     (?:[0-9A-Fa-f]{0,4}:){2,7}\d{1,3}(?:\.\d{1,3}){3}
     (?:%(?![0-9A-Fa-f]{2})[A-Za-z0-9._~-]{1,32})?
     (?!\w)(?!\.\d))
| (?P<ipv6>
     (?<![0-9A-Fa-f:.])
     (?: (?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}
       | (?:[0-9A-Fa-f]{1,4}:){1,7}:
       | (?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}
       | (?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}
       | (?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}
       | (?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}
       | (?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}
       | [0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}
       | :(?::[0-9A-Fa-f]{1,4}){1,7})
     (?:%(?![0-9A-Fa-f]{2})[A-Za-z0-9._~-]{1,32})?
     (?![0-9A-Fa-f:]))
| (?P<ipv4>
     (?<![\d.])
     (?:0[xX][0-9A-Fa-f]{1,16}|\d{1,20})
     (?:\.(?:0[xX][0-9A-Fa-f]{1,16}|\d{1,20})){3,}
     (?!\d))
| (?P<defanged>
     (?<![\d.])
     \d{1,20}(?:\s?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\])\s?\d{1,20}){3}
     (?!\d))
| (?P<entropy>
     (?<![0-9A-Za-z])
     (?: [0-9a-fA-F]{32,}
       | (?=[A-Za-z0-9+/_-]*[A-Z])(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*[0-9])
         [A-Za-z0-9+/_-]{32,}={0,2})
     (?![0-9A-Za-z]))
"""

# A compact address is the last thing tried, after the policy's own ports, and
# the order is load-bearing: a five-digit admin port would otherwise be consumed
# here and handed back unchanged instead of becoming the port placeholder.
# Everything it matches that is not a protected identifier is returned untouched,
# so being last costs nothing else.
#
# Its boundaries are the loosest in the file, and that is safe for the same
# reason: this group's substitution is the identity unless the token resolves to
# a protected identifier, so over-matching costs a lookup and never changes a
# byte of output. A leading dot is allowed (`.0.2.146` is three octets after
# a truncation), a leading word character is allowed (digits glued to a name),
# and the digit run is not capped at ten, because zero-padding an integer past
# the width of a dword is free and used to walk straight through here.
_PATTERN_COMPACT = r"""
| (?P<compact>
     (?<!\d)
     (?: 0[xX][0-9A-Fa-f]{5,20}
       | \d{5,20}
       | \d{1,20}(?:\.\d{1,20}){1,2})
     (?!\d))
"""

# Checked in this order, first match wins. `header_sep` and `header_value` are
# sub-groups of `header` and are read, never dispatched on.
_GROUP_ORDER = (
    "header", "webhook", "urlcred", "clicred", "secret", "bearer", "apikey",
    "email", "uncpath", "userdir", "winpath", "posixpath", "cidr",
    "ipv6mapped", "ipv6", "ipv4", "defanged", "entropy", "port", "compact",
)


@functools.lru_cache(maxsize=8)
def _compiled(policy: InfrastructurePolicy) -> re.Pattern[str]:
    """The master pattern for one policy. Cached: the policy is hashable."""
    source = _PATTERN_SOURCE
    # The boundary excludes digits and a dot, not every word character: a port
    # glued to a name is still the port, and it was reachable that way. A longer
    # digit run around it (one extra digit either side) is a different number the
    # boundary rejects whole, and a hex digest long enough to hide one is consumed
    # by `entropy` first. A literal port (a `from_values` caller) is matched as
    # itself; a digest port (`DEFAULT_INFRASTRUCTURE`) has no literal to spell, so
    # the group captures any short bare digit run and the substitution decides by
    # digest, which is why the group's own precision is only the boundary.
    port_alts = [re.escape(port) for port, _ in policy.ports]
    if policy.port_digests:
        port_alts.append(r"\d{4,5}")
    if port_alts:
        source += rf"| (?P<port>(?<![\d.])(?:{'|'.join(port_alts)})(?!\d))" + "\n"
    return re.compile(source + _PATTERN_COMPACT, re.VERBOSE)


def _basename(path: str) -> str:
    """The last segment of a path written with either separator."""
    return re.split(r"[\\/]+", path.rstrip("\\/"))[-1]


def _redact_path(path: str) -> str:
    """Withhold the directory layout, keep the file name.

    The layout is what identifies a developer or a server. The basename is what
    makes an excerpt citable: the session envelope's provenance is the name of
    the session file it was computed from, and losing it would leave a quoted
    record with no way back to the artifact it came from.
    """
    name = _basename(path)
    return f"{PLACEHOLDER_PATH}/{name}" if name else PLACEHOLDER_PATH


# Normalisation. This is where a new encoding is handled, and the pattern list
# above is where one is NOT: adding a seventh surface pattern for the seventh
# spelling of a dot has failed twice, so a decoding that removes a whole class
# goes here instead.
#
# An atom is one character of the normalised view together with the span of the
# original it came from. Every step rewrites atoms, so a hit found in the
# normalised text always knows which bytes of the input to replace: the span of
# a decoded run is the whole run, which is what makes `%2E241` collapse to a
# placeholder rather than to a placeholder with `%2` still hanging off it.
_Atom = tuple[str, int, int]

_PERCENT_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")

# The redactor's base64 candidate. The gate has its own further down, looser at
# every threshold, and a test compares the two numbers: "the gate is more
# paranoid" is only a fact if it is written down as a number somewhere.
#
# Both of this pattern's boundaries used to be wrong, and both failed silently.
# The run had to be 16 characters, which is longer than the base64 of the admin
# subnet (14), of three octets of the ingress (14) or of the admin port (7), so
# those three encoded straight past. And the lookbehind excluded `=`, which
# means a payload in a query string (`?d=ODAu...`) was never a candidate at all
# -- the ordinary way an encoded value travels in this corpus. The floor is now
# the shortest run that can carry `_REDACTOR_BASE64_MIN_BYTES`, and `=` before
# the run is a separator like any other.
_REDACTOR_BASE64_RUN = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{7,}={0,2}(?![A-Za-z0-9+/=_-])")
_REDACTOR_BASE64_MIN_BYTES = 5

_MAX_DECODE_ROUNDS = 8


@functools.lru_cache(maxsize=8192)
def _ascii_fold(char: str) -> str | None:
    """The ASCII spelling of one compatibility character, or None if it has none.

    The fullwidth digits and the fullwidth full stop are another whole class of
    address spelling, and NFKC is the class rather than a list of its members.
    Only a decomposition that is pure ASCII is taken, so a French accent, which
    the SOC rationales are full of, is left exactly as written.
    """
    if char.isascii():
        return None
    folded = unicodedata.normalize("NFKC", char)
    return folded if folded != char and folded.isascii() else None


def _fold_atoms(atoms: list[_Atom]) -> list[_Atom]:
    """Drop the Unicode format characters and fold compatibility spellings.

    Cf is the whole category rather than a list of six code points on purpose.
    `192.0.2<ZWSP>.146` is not a different address, and neither is the same
    line written with a soft hyphen, a word joiner or a byte-order mark; the
    category is the class, and enumerating its members is how the previous two
    rounds of this went.

    Run after every decoding, not only at the start: a base64 payload can carry
    its own zero-width separators, and stripping them once before the decode
    left that spelling untouched.
    """
    out: list[_Atom] = []
    for char, start, end in atoms:
        if unicodedata.category(char) == "Cf":
            continue
        folded = _ascii_fold(char)
        if folded is None:
            out.append((char, start, end))
        else:
            out.extend((piece, start, end) for piece in folded)
    return out


def _atomise(text: str) -> list[_Atom]:
    """One atom per character of `text`, folded."""
    return _fold_atoms([(char, index, index + 1) for index, char in enumerate(text)])


def _fold_text(text: str) -> str:
    """`_fold_atoms` without the spans, for a caller that rewrites rather than
    substitutes."""
    return "".join(atom[0] for atom in _fold_atoms([(char, 0, 0) for char in text]))


def _collapse(atoms: list[_Atom], pattern: re.Pattern[str], replace) -> list[_Atom]:
    """Rewrite every match of `pattern`, mapping the result onto its own span.

    `replace` returns the text a match becomes, or None to leave it alone.
    """
    joined = "".join(atom[0] for atom in atoms)
    out: list[_Atom] = []
    position = 0
    for match in pattern.finditer(joined):
        replacement = replace(match)
        if replacement is None:
            continue
        out.extend(atoms[position:match.start()])
        start = atoms[match.start()][1]
        end = atoms[match.end() - 1][2]
        out.extend((char, start, end) for char in replacement)
        position = match.end()
    if not position:
        return atoms
    out.extend(atoms[position:])
    return out


def _decode_base64_run(run: str, min_bytes: int) -> str | None:
    """The text a base64 run carries, or None if it carries no text.

    Deliberately strict about what counts as carrying text: the payload must be
    printable ASCII from end to end ONCE FOLDED. That is what separates an
    address someone encoded from a hex digest that happens to sit in the base64
    alphabet, and for a long run the separation is not close: thirty random
    bytes are all printable about four times in ten million.

    Be clear about what a short `min_bytes` costs, because both callers now use
    one. At five bytes the same arithmetic gives roughly seven junk decodes per
    thousand candidate runs, so short payloads are common enough to matter. They
    are still harmless: a decoded run is only ever SCANNED, so a payload holding
    nothing protected changes no byte of output and reports no finding, and five
    printable characters cannot hold a dotted quad. The floor is low because the
    shortest protected value, a port, is five characters.

    The fold is why this reads UTF-8 rather than testing the raw bytes. Testing
    bytes made the acceptance rule a spelling rule again: the base64 of an
    address carrying one zero-width space is three bytes of UTF-8 that are not
    printable ASCII, so the payload was refused and the address published. The
    format characters come out in the fold, exactly as they do everywhere else
    in this module, and then the rule applies to what is left.

    `min_bytes` is the caller's, not a constant here, because the redactor and
    the gate draw that line in different places on purpose.
    """
    if run.startswith(PLACEHOLDER_MARK[1:]):
        return None  # this module's own output, not an encoding of anything
    body = run.rstrip("=").replace("-", "+").replace("_", "/")
    if len(body) % 4 == 1:
        return None
    padded = body + "=" * (-len(body) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        folded = _fold_text(decoded.decode("utf-8"))
    except UnicodeDecodeError:
        return None
    if len(folded) < min_bytes or not all(0x20 <= ord(char) <= 0x7E for char in folded):
        return None
    return folded


def _percent_replacement(match: re.Match[str]) -> str | None:
    value = int(match.group(1), 16)
    return chr(value) if value < 0x80 else None


def _redactor_base64_replacement(match: re.Match[str]) -> str | None:
    return _decode_base64_run(match.group(0), _REDACTOR_BASE64_MIN_BYTES)


def _normalised_atoms(text: str) -> list[_Atom]:
    """The scanned view of `text`, and the map back to what was written.

    The four rewrites run to a FIXED POINT rather than in a fixed order, which
    is the difference between removing a class of spelling and removing one
    layer of it. In a fixed order, base64 wrapping a percent-encoded address
    survived (`b64("80%2E241...")` decoded to a percent-escaped address that
    nothing decoded again), base64 wrapping base64 survived, and a payload
    carrying its own zero-width separators survived because the format
    characters were stripped before the decode that revealed them. Each rewrite
    only ever shortens the view, so the loop terminates; the round cap is
    belt and braces, not the mechanism.
    """
    atoms = _atomise(text)
    view = "".join(atom[0] for atom in atoms)
    for _round in range(_MAX_DECODE_ROUNDS):
        atoms = _collapse(atoms, _PERCENT_ESCAPE, _percent_replacement)
        atoms = _collapse(atoms, _REDACTOR_BASE64_RUN, _redactor_base64_replacement)
        atoms = _collapse(atoms, _DEFANG, lambda _match: ".")
        atoms = _fold_atoms(atoms)
        rewritten = "".join(atom[0] for atom in atoms)
        if rewritten == view:
            break
        view = rewritten
    return atoms


def _spans_from(atoms: list[_Atom], start: int, end: int) -> tuple[int, int]:
    """The span of the original that the normalised slice `[start:end)` covers."""
    return atoms[start][1], atoms[end - 1][2]


def redact_text(
    text: str,
    salt: str,
    *,
    keep_private: bool = False,
    policy: InfrastructurePolicy = DEFAULT_INFRASTRUCTURE,
) -> str:
    """Mask every identifier in one pass over `text`.

    Addresses become pseudonyms (see `redact_ip`); credentials, webhook URLs,
    absolute filesystem paths, email addresses and long high-entropy runs become
    named placeholders; a cookie or authorization value is replaced wholesale
    rather than pseudonymised, because the shape of a session token is itself
    information and because part of a credential is still a credential.

    Apply it once. The placeholders survive a second pass unchanged, but the
    address pseudonyms are themselves addresses and would be mapped again.

    The scan runs over two views of the text and the results are merged. The
    normalised view (see `_normalised_atoms`) has the format characters removed,
    the percent-escapes decoded, the base64 runs expanded and the defanging
    undone, and every hit in it carries the span of the original it came from,
    so the placeholder lands on the bytes that were written rather than on the
    decoded ones. The raw view is scanned too, because rules like the
    high-entropy run are about the surface form and a decoded view no longer has
    it. Where the two overlap the longer span wins, which is the safe direction:
    more of the original is withheld, never less.

    Known limit, stated rather than hidden: an unstructured `Cookie:` header
    carrying several pairs is masked from its name to the first whitespace or
    separator, so a second pair on the same line is only caught if its own name
    is one this recognises. In JSON, where the value is quote-delimited, the
    whole value goes.
    """
    # Validated up front so a bad salt fails before any substitution rather than
    # on the first address, which could be halfway through a file.
    _require_salt(salt)

    def replace(match: re.Match[str]) -> str:
        # groupdict rather than group(name): the port group only exists for a
        # policy that names a port, and group("port") would raise for the rest.
        matched = match.groupdict()
        kind = next((name for name in _GROUP_ORDER if matched.get(name) is not None), None)
        raw = match.group(0)

        if kind == "header":
            return _header_replacement(match)
        if kind == "webhook":
            return PLACEHOLDER_WEBHOOK
        if kind == "urlcred":
            return _url_credential_replacement(raw)
        if kind == "clicred":
            return _cli_credential_replacement(raw)
        if kind == "secret":
            return _secret_replacement(raw)
        if kind in ("bearer", "apikey"):
            return PLACEHOLDER_SECRET
        if kind == "email":
            return PLACEHOLDER_EMAIL
        if kind in ("uncpath", "userdir", "winpath", "posixpath"):
            return _redact_path(raw)
        if kind == "cidr":
            return _redact_cidr(raw, salt, keep_private=keep_private, policy=policy)
        if kind in ("ipv4", "defanged", "ipv6", "ipv6mapped"):
            if kind in ("ipv4", "defanged") and refang(raw).count(".") > 3:
                # A dotted run longer than an address. It denotes no address, so
                # the module's standing rule withholds it, and it is withheld
                # WHOLE: pseudonymising the leading quad and leaving the rest
                # produced `<fresh address>.146`, which the gate reads as yet
                # another address and which tells a reader the last octet of the
                # one that was masked.
                return protected_window_placeholder(raw, policy) or PLACEHOLDER_ADDRESS
            try:
                return redact_ip(raw, salt, keep_private=keep_private, policy=policy)
            except ValueError:
                # An address-shaped token that denotes no address. Withheld, not
                # published: `0192.0.2.146` is refused by every parser and read
                # as an address by every human.
                return PLACEHOLDER_ADDRESS
        if kind == "compact":
            return _redact_compact(raw, policy)
        if kind == "port":
            return policy.port_placeholder(raw) or raw
        if kind == "entropy":
            return PLACEHOLDER_TOKEN
        return raw

    pattern = _compiled(policy)
    atoms = _normalised_atoms(text)
    normalised = "".join(atom[0] for atom in atoms)

    # (start, end, replacement, from the normalised view). Both views are
    # scanned; a hit found in the normalised one is placed back on the span of
    # the original it was decoded from.
    hits: list[tuple[int, int, str, int]] = []
    for match in pattern.finditer(normalised):
        start, end = _spans_from(atoms, match.start(), match.end())
        hits.append((start, end, replace(match), 0))
    if normalised != text:
        for match in pattern.finditer(text):
            hits.append((match.start(), match.end(), replace(match), 1))

    # Longest span first at a given start, and the decoded reading ahead of the
    # raw one at equal span: a hit that names the infrastructure is more useful
    # to a reader than one that says a run of characters had high entropy.
    hits.sort(key=lambda hit: (hit[0], -(hit[1] - hit[0]), hit[3]))
    out: list[str] = []
    position = 0
    for start, end, replacement, _view in hits:
        if start < position:
            continue  # already inside a span another hit withheld
        out.append(text[position:start])
        out.append(replacement)
        position = end
    out.append(text[position:])
    return "".join(out)


_URL_CREDENTIAL = re.compile(
    r"^(?P<prefix>[A-Za-z][A-Za-z0-9+.-]*://)(?P<user>[^\s/@:]{1,64}):")
_CLI_CREDENTIAL = re.compile(r"^(?P<flag>--?[A-Za-z]+)(?P<sep>[=\s]+)(?P<value>.+)$")
_CLI_USER_FLAGS = frozenset({"-u", "--u", "-user", "--user", "-username", "--username"})


def _url_credential_replacement(raw: str) -> str:
    """Keep the scheme and the account name, drop the password.

    The account name is kept because in this corpus it is the finding: which
    account an attacker tried is the evidence a honeypot record exists to carry.
    The password after the colon is never evidence of anything.
    """
    match = _URL_CREDENTIAL.match(raw)
    if not match:
        return f"{PLACEHOLDER_SECRET}@"
    return f"{match.group('prefix')}{match.group('user')}:{PLACEHOLDER_SECRET}@"


def _cli_credential_replacement(raw: str) -> str:
    """Keep the flag, and the account name where the flag carries one."""
    match = _CLI_CREDENTIAL.match(raw)
    if not match:
        return PLACEHOLDER_SECRET
    flag, sep, value = match.group("flag"), match.group("sep"), match.group("value")
    if flag.lower() in _CLI_USER_FLAGS and ":" in value:
        user, _, _secret = value.partition(":")
        return f"{flag}{sep}{user}:{PLACEHOLDER_SECRET}"
    return f"{flag}{sep}{PLACEHOLDER_SECRET}"


def _redact_compact(raw: str, policy: InfrastructurePolicy) -> str:
    """A protected address written without its dots, or an ordinary number.

    `3221226130`, `0xc0000292` and `192.0.658` all resolve to `192.0.2.146`, so
    a protected identifier written any of those ways is withheld, and so is the
    same integer padded with leading zeros past the width of a dword. Three
    consecutive octets go too, per the judgement recorded in the module
    docstring, and so does a protected value sitting inside a longer dotted run
    (`5.<dword>` was the shape that got past this). Anything else is returned
    unchanged, because at this width a run of digits is a count, an id or a
    duration far more often than an address, and that is what lets this group
    have the loosest boundaries in the file. `find_leaks` answers the same
    question with the same function, so the two can never disagree about
    whether one of these tokens is safe.
    """
    return protected_window_placeholder(raw, policy) or raw


def _header_replacement(match: re.Match[str]) -> str:
    """Keep the header name and the separator, drop the whole value."""
    name = match.group(0)[: match.start("header_sep") - match.start(0)]
    return f"{name}{match.group('header_sep')}{PLACEHOLDER_HEADER_VALUE}"


_SECRET_SEPARATOR = re.compile(r"""(["']?\s*[:=]\s*["']?)""")


def _secret_replacement(raw: str) -> str:
    """Keep the field name and the separator, drop the value."""
    head, sep, _value = _SECRET_SEPARATOR.split(raw, maxsplit=1)[:3]
    return f"{head}{sep}{PLACEHOLDER_SECRET}"


def _redact_cidr(
    raw: str,
    salt: str,
    *,
    keep_private: bool,
    policy: InfrastructurePolicy,
) -> str:
    """Pseudonymise a network, keeping its prefix length.

    A prefix length is structure, not identity, and dropping it would make a
    quoted firewall or scope line unreadable.
    """
    address, _, prefix = raw.partition("/")
    try:
        redacted = redact_ip(address, salt, keep_private=keep_private, policy=policy)
    except ValueError:
        # Same rule as a bare address-shaped token: a parse failure is not a
        # pass, and the prefix length is structure worth keeping either way.
        return f"{PLACEHOLDER_ADDRESS}/{prefix}"
    if redacted.startswith(PLACEHOLDER_MARK):
        return redacted  # a named placeholder already names the whole range
    return f"{redacted}/{prefix}"


# The publication gate. Its design rule is an asymmetry: a false alarm here
# costs an author five minutes, and a false all-clear here is the argument that
# a file was checked before it shipped. Everything below follows from that, and
# the point of the rest of this comment is that it follows BY CONSTRUCTION and
# not by intention, because "the gate is more paranoid" was written here once
# before while the two sides shared the constant that made them equally blind.
#
# What the gate shares with the redactor, on purpose:
#
# - the value-level parsers, `ipv4_candidates`, `three_octet_placeholder` and
#   `protected_window_placeholder`. What `0300.00.02.0222` denotes has one
#   answer; two would be a way for the checker and the redactor to disagree
#   about what is safe, and the blind spot a second implementation exists to
#   catch lives in candidate scanning, not in the arithmetic;
# - the policy;
# - `_decode_base64_run`, which turns a run that has ALREADY been found into the
#   text it carries. Its acceptance floor is a caller's argument rather than a
#   constant, which is where the two sides differ;
# - the two decodings that have exactly one spelling and therefore nothing to be
#   looser about: `_PERCENT_ESCAPE`, and the Unicode-format-plus-NFKC fold.
#   Cloning those constants would make a sentence in a docstring true and change
#   nothing about what either side can see. That is the whole failure this
#   comment is a correction of, so it is not repeated here in a smaller way.
#
# What it does NOT share, and where each of its own is strictly looser:
#
# - candidate scanning for numbers. The redactor matches address shapes with
#   lookarounds; the gate has none at all. It takes every maximal dotted run and
#   tests every window of one to four groups inside it, so no boundary rule and
#   nothing an attacker appends can exempt a token;
# - base64 detection. `_GATE_BASE64_RUN` has no boundaries, a shorter floor than
#   `_REDACTOR_BASE64_RUN`, and it retries each run at all four alignments,
#   because a payload glued to a prefix is not 4-aligned. `_GATE_BASE64_MIN_BYTES`
#   is below the redactor's floor. The test named
#   `test_the_gate_is_looser_than_the_redactor_at_every_threshold` compares the
#   numbers AND asserts the coverage containment, since equal numbers and equal
#   reach are not the same claim;
# - LaTeX. The gate undoes the typesetting, including `[U+XXXX]`, which is this
#   module's own lossless escape for a character pdflatex cannot set; the
#   redactor runs before typesetting and never meets it;
# - the admin-port boundary, which drops the redactor's trailing lookahead;
# - view construction. Where the redactor decodes IN PLACE, the gate APPENDS,
#   and it closes over the derived views until nothing new appears, so a value
#   wrapped in two encodings is reached and no surface form is ever lost to a
#   decoding. Losing one is the failure mode this function does not get to have.
#
# Its path roots are deliberately narrower than the redactor's. The redactor
# masks `/tmp` and `/dev` because a server layout is not the reader's business;
# this asks a different question, whether publishing the text would identify a
# machine or a person, and `/dev/null` never does.
#
# A backslash reaches this function raw from an excerpt and as
# `\textbackslash{}` from a rendered LaTeX file, and the whole rendered file is
# the last thing checked before publication, so both spellings are matched.
_BACKSLASH = r"(?:\\|\\textbackslash\{\})"

_LEAK_CHECKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows path", re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:(?:[\\/]|\\textbackslash)")),
    ("unc path", re.compile(
        rf"(?<![\w\\]){_BACKSLASH}{{2,4}}[A-Za-z0-9._-]{{1,63}}{_BACKSLASH}")),
    ("user directory", re.compile(
        rf"(?<![\w:/\\])(?:\.{{1,2}}(?:[/]|{_BACKSLASH}))*Users(?:[/]|{_BACKSLASH})"
        r"[A-Za-z0-9._-]")),
    ("posix path", re.compile(
        r"(?<![\w.])/(?:home|root|srv|var|etc|opt|usr|mnt|media|proc|Users|Applications)/")),
    ("email address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("webhook url", re.compile(r"(?i:discord(?:app)?\.com/api/webhooks|hooks\.slack\.com)")),
    ("api key", re.compile(
        r"(?:sk-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|gh[pousr]_[A-Za-z0-9]{20,}"
        r"|AKIA[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})")),
    ("high-entropy run", re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,}(?![0-9A-Za-z])")),
    ("bearer token", re.compile(r"(?i:bearer)\s+[A-Za-z0-9._~+/-]{16,}")),
    # The negative lookahead is what keeps the check from firing on its own
    # cure: after redaction the value is `[REDACTED-SECRET]`, which is still a
    # run of non-space characters after a colon.
    ("url credential", re.compile(
        r"[A-Za-z][A-Za-z0-9+.-]{0,15}://[^\s/@:]{1,64}:(?!\[REDACTED-)[^\s/@]{1,256}@")),
    ("command-line credential", re.compile(
        r"(?<![\w-])--?(?:u|user|username)[=\s]{1,4}[^\s:/]{1,64}:(?!/)(?!\[REDACTED-)[^\s]{1,256}"
        r"|(?<![\w-])--?(?:password|passwd|pass)[=\s]{1,4}(?![-\s])(?!\[REDACTED-)[^\s]{1,256}")),
)

# The gate's number scanner, and it has NO boundary lookarounds of any kind.
# That is the whole design: it takes each maximal run of dot-separated numeric
# groups and hands the run to `_scan_numeric_windows`, which tests every window
# of one to four consecutive groups inside it. Three patterns with three sets of
# lookarounds used to live here, and between them they exempted a token because
# of what came after it -- `<address>.7` and `v<address>.1` were published with
# this function green, which is the failure it does not get to have. A run is a
# candidate; a window is a question; `ipv4_candidates` gives the answer.
#
# Hex groups are accepted without a `0x` prefix nowhere, because `_resolver_octet`
# reads a bare hex group as nothing and the window would be a wasted parse over
# every word containing only the letters a to f.
_GATE_DOTTED_RUN = re.compile(
    r"(?:0[xX][0-9A-Fa-f]{1,16}|\d{1,20})(?:\.(?:0[xX][0-9A-Fa-f]{1,16}|\d{1,20}))*")

_LEAK_DEFANGED = re.compile(
    r"(?<![\d.])\d{1,20}(?:\s?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\])\s?\d{1,20}){3}(?!\d)")

# Permissive, then validated by `ipaddress`. A strict IPv6 alternation is where
# this check went wrong once: it required the compressed form to end the token,
# so `2a01:4f8:c2c:1234::1` matched nothing and would have been published. A
# candidate that is really a timestamp fails to parse and costs nothing. The
# first branch is the IPv4-in-IPv6 form, which the second cannot express: it
# ends in a dotted quad, and the second branch's boundary refuses a trailing
# dot, so `::ffff:192.0.2.146` was invisible to both this and the IPv4 check.
# A zone identifier is part of the token: `fe80::1%eth0` is an address plus the
# name of an interface, and both halves are the lab's business and not a
# reader's.
_LEAK_IPV6 = re.compile(
    r"(?<![0-9A-Za-z:.])"
    r"(?:(?:[0-9A-Fa-f]{0,4}:){2,7}\d{1,3}(?:\.\d{1,3}){3}(?!\w)(?!\.\d)"
    r"|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Za-z:.]))"
    r"(?:%(?![0-9A-Fa-f]{2})[A-Za-z0-9._~-]{1,32})?")
_HEXDIGIT = re.compile(r"[0-9A-Fa-f]")

# The LaTeX escaping the rendered book puts between an excerpt and this check.
# The gate undoes it; the redactor has no reason to, because it runs before the
# typesetting rather than after it. This is the one decoding the two sides do
# not both need.
#
# `[U+XXXX]` is in the list because it is this module's OWN output:
# `latex_escape` writes any character pdflatex cannot set as a visible marker
# rather than dropping it, which is right for a reader and means the character
# is still there. An address in fullwidth digits typesets as
# `[U+FF11][U+FF19]...`, which spells the address to anyone who looks up a code
# point, and the gate read it as no address at all until this line existed. A
# lossless escape is an encoding, and an encoding belongs in the normalisation.
_LATEX_CODE_POINT = re.compile(r"\[U\+([0-9A-Fa-f]{4,6})\]")

_LATEX_UNESCAPES = (
    (r"\textbackslash{}", "\\"),
    (r"\textasciitilde{}", "~"),
    (r"\textasciicircum{}", "^"),
    (r"\textless{}", "<"),
    (r"\textgreater{}", ">"),
    (r"\textbar{}", "|"),
    (r"\%", "%"), (r"\&", "&"), (r"\#", "#"), (r"\_", "_"),
    (r"\$", "$"), (r"\{", "{"), (r"\}", "}"),
)

# The gate's base64 candidate, and every number in it is below the redactor's.
# No lookarounds, so a run glued to anything is still a run; a floor of six
# characters, which is the shortest run that can carry four bytes; and each run
# is retried at all four alignments, because a payload with a prefix stuck to it
# does not start on a 4-character boundary and would decode as nothing.
_GATE_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{6,}={0,2}")
_GATE_BASE64_MIN_BYTES = 4
_GATE_BASE64_ALIGNMENTS = 4

# How many times the view closure may re-derive from what it derived. Each round
# strictly shrinks a view, so this bounds work rather than correctness; three is
# already a value wrapped in three encodings.
_MAX_GATE_ROUNDS = 3


def _percent_decode_until_stable(text: str) -> str:
    for _round in range(_MAX_DECODE_ROUNDS):
        decoded = _PERCENT_ESCAPE.sub(
            lambda match: chr(int(match.group(1), 16))
            if int(match.group(1), 16) < 0x80 else match.group(0),
            text,
        )
        if decoded == text:
            return text
        text = decoded
    return text


def _gate_normalise(text: str) -> str:
    """One view, decoded to a fixed point rather than in a fixed order.

    Order was a bug here as well as in the redactor: percent-decoding before
    stripping the format characters leaves `%2<ZWSP>E` alone, and stripping
    before decoding leaves the separators a decoded payload carries. Repeating
    the whole set until it stops changing removes the ordering question.
    """
    for _round in range(_MAX_DECODE_ROUNDS):
        rewritten = refang(
            _percent_decode_until_stable(_fold_text(_unescape_latex(text))))
        if rewritten == text:
            return text
        text = rewritten
    return text


def _gate_base64_payloads(text: str) -> list[str]:
    """Every base64 run in `text` that could carry printable ASCII, decoded.

    Over-eager on purpose, at all four alignments and with no boundary rule.
    A junk decode costs one more short string to scan and reports nothing; a run
    that was not a candidate at all reports nothing either, and that is the
    failure that ships a book.
    """
    payloads = []
    for match in _GATE_BASE64_RUN.finditer(text):
        run = match.group(0)
        for offset in range(_GATE_BASE64_ALIGNMENTS):
            if len(run) - offset < 6:
                break
            decoded = _decode_base64_run(run[offset:], _GATE_BASE64_MIN_BYTES)
            if decoded is not None:
                payloads.append(decoded)
    return payloads


def _gate_views(text: str) -> tuple[str, ...]:
    """The raw text and the closure of every view derivable from it.

    Returned as separate strings rather than concatenated so a pattern cannot
    match across the seam between two of them and invent a finding.

    A closure rather than two hand-written rounds. Where the redactor decodes in
    place, the gate appends, so no surface form is ever lost to a decoding; and
    it keeps deriving from what it derived until nothing new appears, so base64
    around percent-encoding around an address is reached without anyone having
    to have thought of that particular stack.
    """
    views = [text]
    seen = {text}
    frontier = [text]
    for _round in range(_MAX_GATE_ROUNDS):
        derived = []
        for view in frontier:
            for candidate in (_gate_normalise(view), *_gate_base64_payloads(view)):
                if candidate and candidate not in seen:
                    seen.add(candidate)
                    views.append(candidate)
                    derived.append(candidate)
        if not derived:
            break
        frontier = derived
    return tuple(views)


def _code_point_replacement(match: re.Match[str]) -> str:
    """One `[U+XXXX]` marker back to its character, or left alone.

    Six hex digits reach past the end of Unicode and a lone surrogate cannot be
    encoded, so a marker that names neither a real character is left as written
    rather than raising. The gate must not be the thing that crashes the
    publication run.
    """
    value = int(match.group(1), 16)
    if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
        return match.group(0)
    return chr(value)


def _unescape_latex(text: str) -> str:
    """Undo the typesetting, including this module's own visible code points.

    The `[U+XXXX]` pass is not guarded by the backslash shortcut below: a marker
    carries no backslash, so a line of nothing but markers would have skipped
    the whole function.
    """
    if "[U+" in text:
        text = _LATEX_CODE_POINT.sub(_code_point_replacement, text)
    if "\\" not in text:
        return text
    for escaped, plain in _LATEX_UNESCAPES:
        text = text.replace(escaped, plain)
    return text


def _in_documentation(addr: _Address) -> bool:
    """True for an address a reader is meant to see, per RFC 5737 and RFC 3849."""
    return any(
        addr.version == net.version and addr in net for net in _DOCUMENTATION_NETS
    )


def find_leaks(
    text: str,
    *,
    policy: InfrastructurePolicy = DEFAULT_INFRASTRUCTURE,
) -> list[str]:
    """Everything in `text` that must not be published, as readable findings.

    An address is a finding unless it sits in a documentation range: this
    function knows nothing about `keep_private`, because a topology kept on
    purpose is still a topology once the file is on a shelf.

    An address-shaped token that parses under no reading is a finding too. The
    checker's job is to refuse, not to guess: `0192.0.2.146` is rejected by every
    parser and read as an address by every reader, and an earlier version of this
    function dropped it on exactly that parse failure.

    The design rule is the asymmetry stated above the pattern table: a false
    alarm is acceptable and a false all-clear is not. So the text is checked in
    several views (see `_gate_views`) and every candidate boundary here is looser
    than the redactor's counterpart, which means this can flag a version string,
    an identifier that happens to contain the admin port, or a base64 blob that
    decodes to something innocent. Read a finding as a question, not a verdict;
    the one thing it will not do is stay quiet about a value the redactor left.

    Returns an empty list when the text is publishable. The findings quote the
    offending value so a failure is actionable; do not write them into a file.
    """
    findings: list[str] = []
    seen: set[str] = set()

    def report(finding: str) -> None:
        # The same value found in two views is one finding: the views overlap by
        # construction, and a doubled list reads as a worse problem than it is.
        if finding not in seen:
            seen.add(finding)
            findings.append(finding)

    for view in _gate_views(text):
        _scan_one_view(view, policy, report)

    return findings


def _scan_one_view(text: str, policy: InfrastructurePolicy, report) -> None:
    """Every check, over one view of the document. See `find_leaks`."""
    for label, pattern in _LEAK_CHECKS:
        for match in pattern.finditer(text):
            report(f"{label}: {match.group(0)[:80]}")

    for match in _GATE_DOTTED_RUN.finditer(text):
        _scan_numeric_windows(match.group(0), policy, report)

    for match in _LEAK_DEFANGED.finditer(text):
        _scan_numeric_windows(refang(match.group(0)), policy, report)

    for match in _LEAK_IPV6.finditer(text):
        raw = match.group(0)
        literal = raw.partition("%")[0]
        if not _HEXDIGIT.search(literal):
            continue  # a bare `::` is punctuation here, not the unspecified address
        try:
            addr = ipaddress.IPv6Address(literal)
        except ValueError:
            continue
        # The literal and whatever IPv4 address it carries: `::ffff:a.b.c.d` is
        # a policy host that no lookup on the IPv6 string will ever find.
        embedded = _embedded_ipv4s(addr)
        v6_readings: tuple[_Address, ...] = (addr, *embedded)
        named = _named_placeholder(v6_readings, policy)
        # A mapped literal is documentation when the address it carries is: the
        # RFC 3849 prefix does not contain `::ffff:192.0.2.1`, and refusing that
        # would make the gate red on a hand-written documentation example.
        documented = _in_documentation(addr) or bool(embedded) and all(
            _in_documentation(reading) for reading in embedded
        )
        if named:
            report(f"infrastructure identifier {named}: {raw}")
        elif not documented:
            report(f"IPv6 outside the documentation range: {raw}")
        elif raw != literal:
            report(f"interface name published beside an address: {raw}")

    for port, placeholder in policy.ports:
        # Looser than the redactor's port group, which also demands `(?!\d)`.
        # A number that merely starts with the admin port is a false alarm this
        # function is allowed to raise.
        if re.search(rf"(?<!\d){re.escape(port)}", text):
            # Named, like every other finding, so a failure says WHICH
            # identifier got out rather than only that something did.
            report(f"infrastructure identifier {placeholder}: port {port}")

    if policy.port_digests:
        # The admin port is held as a digest, so there is no literal to grep for
        # above: scan each short bare digit run and let `port_placeholder` decide
        # by digest, the same value-level test the redactor's port group applies.
        # This runs over every view, so a port carried through base64 or
        # percent-encoding is decoded into a view and flagged here too.
        for match in re.finditer(r"(?<!\d)\d{4,5}(?!\d)", text):
            placeholder = policy.port_placeholder(match.group(0))
            if placeholder:
                report(f"infrastructure identifier {placeholder}: port {match.group(0)}")


def _scan_numeric_windows(run: str, policy: InfrastructurePolicy, report) -> None:
    """Every window of one to four groups of one dotted run. See `find_leaks`.

    A window of any width is a finding when it names a protected identifier, and
    a window of exactly three is a finding when it is three consecutive octets
    of one. A window of exactly four is a finding unless it is a documentation
    address, which includes the case where it parses as no address at all: the
    checker's job is to refuse, not to guess, and `0192.0.2.146` is rejected by
    every parser and read as an address by every reader.

    A window of one or two is checked against the policy and nothing else. Two
    octets are a prefix shared with millions of hosts, and a bare integer is a
    row count far more often than a dword; demanding that either sit in a
    documentation range would fail on the first table in the paper.
    """
    parts = [part for part in run.split(".") if part]
    for size in (1, 2, 3, 4):
        for start in range(len(parts) - size + 1):
            window = ".".join(parts[start:start + size])
            readings = ipv4_candidates(window)
            named = _named_placeholder(readings, policy)
            if named:
                # The placeholder names which identifier this is, so a failure
                # says whether the ingress, the admin port or the admin subnet
                # got out, not merely that something did.
                report(f"infrastructure identifier {named}: {window}")
                continue
            if size == 3:
                octets = three_octet_placeholder(window, policy)
                if octets:
                    report(
                        f"three octets of infrastructure identifier {octets}: {window}")
                continue
            if size != 4:
                continue
            if not readings:
                report(f"address-shaped token that parses as no address: {window}")
            elif not all(_in_documentation(addr) for addr in readings):
                report(f"IPv4 outside the documentation ranges: {window}")


# Typesetting. An excerpt is quoted verbatim, so every character that means
# something to LaTeX has to stop meaning it.
_LATEX_ESCAPES = {
    "\\": r"\textbackslash{}",
    "{": r"\{",
    "}": r"\}",
    "$": r"\$",
    "&": r"\&",
    "#": r"\#",
    "%": r"\%",
    "_": r"\_",
    "^": r"\textasciicircum{}",
    "~": r"\textasciitilde{}",
    "<": r"\textless{}",
    ">": r"\textgreater{}",
    "|": r"\textbar{}",
}

# Characters pdflatex with inputenc cannot typeset from a UTF-8 source. Latin-1
# letters are not in this table: they typeset correctly and the SOC triage
# rationales are written in French, so mangling them would corrupt the evidence.
_UNICODE_ESCAPES = {
    " ": "~",
    "–": "--",
    "—": "--",
    "‘": "`",
    "’": "'",
    "“": "``",
    "”": "''",
    "•": r"\textbullet{}",
    "…": r"\ldots{}",
    "→": r"$\rightarrow$",
    "←": r"$\leftarrow$",
    "≠": r"$\neq$",
    "≤": r"$\leq$",
    "≥": r"$\geq$",
    "±": r"$\pm$",
    "×": r"$\times$",
}

_HYPHEN_RUN = re.compile(r"-{2,}")


def latex_escape(text: str) -> str:
    r"""Make `text` safe to typeset verbatim, keeping every character visible.

    Three classes are handled. LaTeX's ten special characters become their
    escapes. A character pdflatex cannot encode becomes a LaTeX command with the
    same meaning, or, failing that, a visible `[U+XXXX]` marker: a dropped
    character would silently change a quoted record. And a run of two or more
    hyphens is broken with an empty group, which renders identically and makes
    a run of three hyphens impossible to emit, since the book bans that sequence
    outright and a quoted `--flag` would otherwise smuggle one in.
    """
    out: list[str] = []
    for char in text:
        if char in _LATEX_ESCAPES:
            out.append(_LATEX_ESCAPES[char])
        elif char in _UNICODE_ESCAPES:
            out.append(_UNICODE_ESCAPES[char])
        elif char == "\t":
            out.append("    ")
        elif ord(char) < 0x20:
            out.append(f"[U+{ord(char):04X}]")
        elif ord(char) < 0x7F or 0xA1 <= ord(char) <= 0xFF:
            out.append(char)
        else:
            out.append(f"[U+{ord(char):04X}]")
    escaped = "".join(out)
    return _HYPHEN_RUN.sub(lambda m: "-{}" * (len(m.group(0)) - 1) + "-", escaped)


def truncate_field(value: str, width: int, *, marker: str = "...") -> str:
    """Shorten `value` to `width` characters, saying so with a visible marker.

    Silent truncation is the failure this avoids: a reader who cannot see that a
    field was cut will read the stump as the whole value. `width` counts the
    marker, so the result is never wider than asked.
    """
    if width <= len(marker):
        raise ValueError(f"width {width} leaves no room for the marker {marker!r}")
    if len(value) <= width:
        return value
    return value[: width - len(marker)] + marker
