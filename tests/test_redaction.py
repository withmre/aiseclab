"""Adversarial tests for the redaction layer, and the guard on what it publishes.

Two jobs, and the second is the one that matters. The first half tests
`defensestack.redaction` against the properties it claims: a pseudonym is stable
under one salt and different under another, never equals its own input, and no
input address survives anywhere in the output. The second half reads the
generated `paper/generated/listings.tex` and asserts that the file the book
actually ships carries no address outside the documentation ranges, no
production identifier, no developer path and nothing shaped like a credential.

The second half deliberately shares nothing with the module it guards: not its
patterns, and not its parser. It finds candidates with a scanner written from
the requirement and resolves them with `socket.inet_aton` and
`socket.inet_pton`, the C resolver, which is a different implementation of the
same question and is also the implementation an attacker's tooling will use. A
guard built from the redactor's own regexes cannot fail on the redactor's blind
spot, and the blind spot is the whole risk. This repository has the lesson
written down from the backup incident of 2026-08-14: a test that asserts against
the source it guards becomes that source's bodyguard the day the source is
wrong. An earlier version of this file defined the module's IPv4 pattern
verbatim, comment included, and inherited every hole in it.
"""

from __future__ import annotations

import base64
import ipaddress
import re
import socket
from pathlib import Path

import pytest

from defensestack.redaction import (
    DEFAULT_INFRASTRUCTURE,
    PLACEHOLDER_ADDRESS,
    PLACEHOLDER_EMAIL,
    PLACEHOLDER_HEADER_VALUE,
    PLACEHOLDER_MARK,
    PLACEHOLDER_PATH,
    PLACEHOLDER_SECRET,
    PLACEHOLDER_TOKEN,
    PLACEHOLDER_VPS_ADDRESS,
    PLACEHOLDER_WEBHOOK,
    InfrastructurePolicy,
    find_leaks,
    infrastructure_digest,
    latex_escape,
    redact_ip,
    redact_text,
    truncate_field,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
LISTINGS = REPO_ROOT / "paper" / "generated" / "listings.tex"
DEPLOY_SCRIPT = REPO_ROOT / "deploy" / "vps_setup_post_deploy.sh"
REDACTION_SOURCE = REPO_ROOT / "defensestack" / "redaction.py"

SALT = "test-salt-one"
OTHER_SALT = "test-salt-two"

# An address in the RFC 2544 benchmarking range, which is neither production nor
# documentation space, used wherever a test needs a protected value of its own.
EXAMPLE_HOST = "198.18.0.99"
EXAMPLE_PLACEHOLDER = "[REDACTED-EXAMPLE-HOST]"
EXAMPLE_POLICY = InfrastructurePolicy.from_values(
    hosts=((EXAMPLE_HOST, EXAMPLE_PLACEHOLDER),))

# A policy with one of each kind of protected identifier, so the adversarial
# corpus can exercise the host, the port and the network arms without any test
# in this file carrying a production value. Everything here is RFC 2544
# benchmarking space or an arbitrary high port.
EXAMPLE_PORT = "51423"
EXAMPLE_PORT_PLACEHOLDER = "[REDACTED-EXAMPLE-PORT]"
EXAMPLE_SUBNET = "198.18.66.0/24"
EXAMPLE_SUBNET_HOST = "198.18.66.7"
EXAMPLE_SUBNET_PLACEHOLDER = "[REDACTED-EXAMPLE-SUBNET]"
FULL_EXAMPLE_POLICY = InfrastructurePolicy.from_values(
    hosts=((EXAMPLE_HOST, EXAMPLE_PLACEHOLDER),),
    ports=((EXAMPLE_PORT, EXAMPLE_PORT_PLACEHOLDER),),
    networks=((EXAMPLE_SUBNET, EXAMPLE_SUBNET_PLACEHOLDER),),
)

# The ranges reserved for documentation, written out here rather than imported,
# so this file states the requirement instead of restating the implementation.
DOC_V4 = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
DOC_V6 = ipaddress.IPv6Network("2001:db8::/32")

# Candidate scanners, written from the requirement and not from the module. No
# boundary lookarounds, no octet width limit, leading zeros allowed, hex allowed:
# anything that could be an address under any notation is a candidate, and the
# resolver decides. Over-matching costs a wasted parse; under-matching is how the
# production address gets published.
_DOTTED_CANDIDATE = re.compile(r"[0-9A-Fa-fxX]+(?:\.[0-9A-Fa-fxX]+)+")
_COMPACT_CANDIDATE = re.compile(r"(?<![\w.])(?:0[xX][0-9A-Fa-f]+|[0-9]{4,10})(?![\w.])")
_COLON_CANDIDATE = re.compile(r"[0-9A-Fa-f.:]{2,}")
_DEFANG_WRAPPER = re.compile(r"\s?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\])\s?", re.IGNORECASE)


def _resolves_to(token: str) -> set[ipaddress.IPv4Address]:
    """Every address the C resolver reads `token` as. Empty means not an address.

    Two spellings are tried: the token as written, which is what a machine
    connecting to it gets, and the token with its leading zeros removed, which is
    what a person reading it gets. `inet_aton` refuses `0198.18.0.99` because
    080 is not octal, and a guard that stopped there would call the production
    address a non-address and let it through.
    """
    plain = _DEFANG_WRAPPER.sub(".", token.strip())
    stripped = ".".join(part.lstrip("0") or "0" for part in plain.split("."))
    found = set()
    for form in (plain, stripped):
        try:
            found.add(ipaddress.IPv4Address(socket.inet_aton(form)))
        except (OSError, ValueError):
            continue
    return found


def _in_documentation_v4(text: str) -> bool:
    address = ipaddress.ip_address(text)
    return any(address in net for net in DOC_V4)


def _dotted_quads(text: str) -> set[str]:
    """Every token shaped like a four-part address, defanging undone first."""
    refanged = _DEFANG_WRAPPER.sub(".", text)
    return {
        match.group(0) for match in _DOTTED_CANDIDATE.finditer(refanged)
        if match.group(0).count(".") == 3
    }


def _addresses_outside_documentation(text: str) -> list[str]:
    """Four-part tokens that are not documentation addresses, alarms included.

    A token that resolves to nothing is reported rather than skipped. `ipaddress`
    and `inet_aton` both refuse `0198.18.0.99`; a reader does not, and the
    checker's job is to refuse rather than to guess.
    """
    offenders = []
    for token in _dotted_quads(text):
        addresses = _resolves_to(token)
        if not addresses:
            offenders.append(token)
        elif not all(_in_documentation_v4(str(addr)) for addr in addresses):
            offenders.append(token)
    return sorted(offenders)


def _protected_identifiers(text: str, policy=DEFAULT_INFRASTRUCTURE) -> list[str]:
    """Every token that resolves to a policy host or network, in any notation."""
    known = {digest for digest, _name in policy.hosts}
    networks = [ipaddress.ip_network(cidr, strict=False) for cidr, _name in policy.networks]
    refanged = _DEFANG_WRAPPER.sub(".", text)
    tokens = {match.group(0) for match in _DOTTED_CANDIDATE.finditer(refanged)}
    tokens |= {match.group(0) for match in _COMPACT_CANDIDATE.finditer(refanged)}
    # Colon tokens matter on their own account: `::ffff:5051:d292` is the mapped
    # form of the ingress address with no dotted quad anywhere in it to find.
    tokens |= {match.group(0) for match in _COLON_CANDIDATE.finditer(refanged)}
    offenders = []
    for token in sorted(tokens):
        for address in _resolves_to(token) | _embedded_in_ipv6(token):
            if infrastructure_digest(str(address)) in known:
                offenders.append(token)
            elif any(address in network for network in networks):
                offenders.append(token)
    return offenders


def _embedded_in_ipv6(token: str) -> set[ipaddress.IPv4Address]:
    """The IPv4 address inside an IPv6 literal, read off the packed bytes.

    Ten zero bytes then `ffff` is the mapped form and ten zero bytes then two
    more is the v4-compatible form; both carry a real address in their last four
    bytes and neither shows it to a lookup on the IPv6 string.
    """
    if ":" not in token:
        return set()
    try:
        packed = socket.inet_pton(socket.AF_INET6, token)
    except OSError:
        return set()
    if packed[:10] == b"\x00" * 10 and packed[10:12] in (b"\xff\xff", b"\x00\x00"):
        return {ipaddress.IPv4Address(packed[12:])}
    return set()


def _ipv6_literals(text: str) -> list[str]:
    """Every token in `text` the C resolver accepts as an IPv6 address."""
    found = []
    for candidate in {match.group(0) for match in _COLON_CANDIDATE.finditer(text)}:
        if ":" not in candidate:
            continue
        try:
            socket.inet_pton(socket.AF_INET6, candidate)
        except OSError:
            continue
        found.append(candidate)
    return found


def _every_notation(address: str) -> dict[str, str]:
    """One address written every way that still resolves to it.

    The list is the attack surface of a pattern-matching redactor: each of these
    reached an earlier version of `find_leaks` and came back clean.
    """
    packed = int(ipaddress.IPv4Address(address))
    first, second, third, fourth = (
        (packed >> 24) & 0xFF, (packed >> 16) & 0xFF, (packed >> 8) & 0xFF, packed & 0xFF)
    return {
        "dotted quad": address,
        "leading zeros": f"{first:03d}.{second:03d}.{third:03d}.{fourth:03d}",
        "dotted octal": f"0{first:o}.0{second:o}.0{third:o}.0{fourth:o}",
        "dotted hex": f"0x{first:x}.0x{second:x}.0x{third:x}.0x{fourth:x}",
        "mixed base": f"{first}.0x{second:x}.{third}.{fourth}",
        "three part": f"{first}.{second}.{(third << 8) | fourth}",
        "two part": f"{first}.{packed & 0xFFFFFF}",
        "dword decimal": str(packed),
        "dword hex": f"0x{packed:08x}",
        "defanged": address.replace(".", "[.]"),
        "defanged word": address.replace(".", "[dot]"),
        "ipv4-mapped ipv6": f"::ffff:{address}",
        "ipv4-compatible ipv6": f"::{address}",
        "explicit mapped ipv6": f"0:0:0:0:0:ffff:{address}",
    }


# The encodings four reviewers used, as functions rather than as literals, so
# the corpus below states what an attacker DOES instead of what one attacker
# once typed. Every one of these is applied to a value this file owns.
def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _pct(text: str) -> str:
    """Percent-encode every character, which is what a shell one-liner emits."""
    return "".join(f"%{byte:02X}" for byte in text.encode("utf-8"))


def _pct_dots(text: str, escape: str = "%2E") -> str:
    return text.replace(".", escape)


def _fullwidth(text: str) -> str:
    """The same digits in the Unicode compatibility block."""
    return "".join(
        chr(ord(char) - 0x30 + 0xFF10) if char.isdigit() else chr(0xFF0E)
        for char in text
    )


# The Unicode format characters that have been used as octet separators, written
# as code points because a literal zero-width character in a source file is
# invisible to the next reader and survives a careless copy. The category is
# what the module removes; these are the members a reviewer reached for, and the
# test exists to show the category covers them.
_INVISIBLES = (
    ("zero-width space", 0x200B),
    ("zero-width non-joiner", 0x200C),
    ("zero-width joiner", 0x200D),
    ("word joiner", 0x2060),
    ("soft hyphen", 0x00AD),
    ("byte-order mark", 0xFEFF),
)

_HOST_DWORD = int(ipaddress.IPv4Address(EXAMPLE_HOST))
_HOST_HEAD_THREE = ".".join(EXAMPLE_HOST.split(".")[:3])
_HOST_TAIL_THREE = ".".join(EXAMPLE_HOST.split(".")[1:])
_HOST_TWO = ".".join(EXAMPLE_HOST.split(".")[:2])


def _adversarial_corpus() -> tuple[tuple[str, str, str, str], ...]:
    """(label, line, token, placeholder) for every spelling four reviewers got past.

    `token` is the exact run of characters that carries the protected value, so
    a test can assert the redactor removed THAT and not merely that the line
    changed. `placeholder` is the identifier the gate must NAME, so a test
    cannot be satisfied by the gate happening to say something else about the
    line: a five-group run reports a stray window as an address outside
    documentation space whether or not the protected value was ever seen, and a
    corpus test that accepted any finding would pass on a gate that never saw
    it. Built from the encoders above rather than pasted, because a corpus of
    literals only ever covers the attack that was already thought of.
    """
    host = EXAMPLE_HOST
    at_host = EXAMPLE_PLACEHOLDER
    urlsafe = base64.urlsafe_b64encode(host.encode()).decode()
    with_zwsp = host.replace(".", "." + chr(0x200B), 1)
    defanged = _pct_dots(host, "[.]")
    cases: list[tuple[str, str, str, str]] = [
        # 1. Percent-encoding. The honeypot corpus demonstrably carries it.
        ("percent-encoded dots",
         f"GET http://{_pct_dots(host)}/wp-login.php", _pct_dots(host), at_host),
        ("doubly percent-encoded dots",
         f"GET http://{_pct_dots(host, '%252E')}/x",
         _pct_dots(host, "%252E"), at_host),
        ("wholly percent-encoded",
         f"GET http://{_pct(host)}/x", _pct(host), at_host),

        # 2. Partial octets. Three of four publish the host to anyone with the /24.
        ("three leading octets",
         f"peer {_HOST_HEAD_THREE} up", _HOST_HEAD_THREE, at_host),
        ("three leading octets, sentence final",
         f"peer {_HOST_HEAD_THREE}. done", _HOST_HEAD_THREE, at_host),
        ("three leading octets, letter after",
         f"peer {_HOST_HEAD_THREE}.x up", _HOST_HEAD_THREE, at_host),
        ("three trailing octets",
         f"peer {_HOST_TAIL_THREE} up", _HOST_TAIL_THREE, at_host),

        # 3. A word character glued to the address.
        ("word characters glued either side",
         f"idPrefix{host}suffix", host, at_host),
        ("percent-escaped slashes around it", f"%2F{host}%2F", host, at_host),

        # 4. Base64. The bare address is under the entropy rule's threshold, and
        # so is everything shorter than it.
        ("base64", f"payload {_b64(host)} end", _b64(host), at_host),
        ("base64, no padding", f"payload {_b64(host).rstrip('=')} end",
         _b64(host).rstrip("="), at_host),
        ("base64 url-safe", f"payload {urlsafe} end", urlsafe, at_host),
        # After `=` the run was not a candidate at all, which is the ordinary
        # shape of an encoded value in a request line.
        ("base64 in a query string",
         f"GET /x?d={_b64(host)} HTTP/1.1", _b64(host), at_host),
        ("base64 of three octets", f"blob {_b64(_HOST_HEAD_THREE)} end",
         _b64(_HOST_HEAD_THREE), at_host),
        ("base64 of the dword", f"blob {_b64(str(_HOST_DWORD))} end",
         _b64(str(_HOST_DWORD)), at_host),
        ("base64 of the admin port", f"blob {_b64(EXAMPLE_PORT)} end",
         _b64(EXAMPLE_PORT), EXAMPLE_PORT_PLACEHOLDER),
        ("base64 of a subnet member", f"blob {_b64(EXAMPLE_SUBNET_HOST)} end",
         _b64(EXAMPLE_SUBNET_HOST), EXAMPLE_SUBNET_PLACEHOLDER),
        ("base64 of base64",
         f"blob {_b64(_b64(host))} end", _b64(_b64(host)), at_host),
        ("base64 of percent-encoding", f"blob {_b64(_pct_dots(host))} end",
         _b64(_pct_dots(host)), at_host),
        ("percent-encoded base64",
         f"blob {_pct(_b64(host))} end", _pct(_b64(host)), at_host),
        ("base64 of the defanged form",
         f"blob {_b64(defanged)} end", _b64(defanged), at_host),
        ("base64 carrying a zero-width space",
         f"blob {_b64(with_zwsp)} end", _b64(with_zwsp), at_host),

        # 6. Zero-padded past the width of a dword, which is free.
        ("zero-padded dword, eleven digits",
         f"peer {_HOST_DWORD:011d} up", f"{_HOST_DWORD:011d}", at_host),
        ("zero-padded dword, twelve digits",
         f"peer {_HOST_DWORD:012d} up", f"{_HOST_DWORD:012d}", at_host),
        # The same defect on the compact group: a dotted group after the dword
        # cancelled the match and handed the integer back untouched.
        ("zero-padded dword with a group after it",
         f"peer {_HOST_DWORD:011d}.5 up", f"{_HOST_DWORD:011d}", at_host),
        ("zero-padded dword with a group before it",
         f"peer 5.{_HOST_DWORD:011d} up", f"{_HOST_DWORD:011d}", at_host),

        # The boundary class the reviewers did not name: a fifth dotted group.
        ("a fifth group after it", f"build {host}.7 ok", host, at_host),
        ("a group before it", f"build 7.{host} ok", host, at_host),
        ("a letter before and a group after", f"build v{host}.1 ok", host, at_host),

        ("defanged", f"peer {defanged} up", defanged, at_host),
        ("fullwidth digits",
         f"peer {_fullwidth(host)} up", _fullwidth(host), at_host),
    ]

    # 5. Invisible separators, one case per member of the category.
    for name, code_point in _INVISIBLES:
        spelling = host.replace(".", chr(code_point) + ".", 1)
        cases.append(
            (f"separated by a {name}", f"peer {spelling} up", spelling, at_host))

    return tuple(cases)


ADVERSARIAL_CORPUS = _adversarial_corpus()
_CORPUS_IDS = [label for label, _line, _token, _named in ADVERSARIAL_CORPUS]


class TestPseudonymsAreStableSaltedAndBounded:
    def test_one_salt_gives_one_pseudonym(self):
        """Linkage is the point: two lines from one source must read as one source."""
        assert redact_ip("8.8.8.8", SALT) == redact_ip("8.8.8.8", SALT)
        assert redact_ip("2a01:4f8:c2c:1234::1", SALT) == redact_ip("2a01:4f8:c2c:1234::1", SALT)

    def test_another_salt_gives_another_pseudonym(self):
        """The salt is the key. A map that ignored it would be a public lookup table.

        Checked over 32 addresses rather than one, because two salts can agree on
        a single address by chance at 1 in 512 and a one-address test would be an
        argument about luck. This is deterministic, not sampled.
        """
        addresses = [f"93.184.{octet}.7" for octet in range(32)]
        disagreements = sum(
            redact_ip(addr, SALT) != redact_ip(addr, OTHER_SALT) for addr in addresses
        )
        assert disagreements >= 30, (
            f"only {disagreements} of {len(addresses)} addresses moved when the salt "
            "changed; the salt is not keying the map"
        )

    def test_the_pseudonym_lands_in_documentation_space(self):
        for raw in ("8.8.8.8", "93.184.216.34", "1.1.1.1", "172.20.0.3", "127.0.0.1"):
            assert _in_documentation_v4(redact_ip(raw, SALT)), raw

    def test_the_ipv6_pseudonym_lands_in_the_documentation_prefix(self):
        pseudonym = ipaddress.ip_address(redact_ip("2a01:4f8:c2c:1234::1", SALT))
        assert pseudonym in DOC_V6

    def test_no_address_is_ever_mapped_to_itself(self):
        """A pseudonym equal to its input is a silent failure, and at 1 slot in 512
        it is an expected one for a corpus already written in documentation space."""
        for last in range(256):
            raw = f"203.0.113.{last}"
            assert redact_ip(raw, SALT) != raw
        assert redact_ip("2001:db8::1", SALT) != "2001:db8::1"

    def test_a_private_address_is_pseudonymised_by_default(self):
        """A lab-internal address is a fact about the lab, so it is not a free pass."""
        for raw in ("192.168.1.50", "10.0.0.7", "172.18.0.3", "127.0.0.1", "169.254.1.1"):
            assert redact_ip(raw, SALT) != raw, raw
            assert _in_documentation_v4(redact_ip(raw, SALT)), raw

    def test_keep_private_preserves_the_topology_on_request(self):
        assert redact_ip("172.18.0.3", SALT, keep_private=True) == "172.18.0.3"
        assert redact_ip("127.0.0.1", SALT, keep_private=True) == "127.0.0.1"
        # A public address is pseudonymised whatever the flag says.
        assert redact_ip("8.8.8.8", SALT, keep_private=True) != "8.8.8.8"

    def test_an_empty_salt_is_refused(self):
        for bad in ("", "   "):
            with pytest.raises(ValueError):
                redact_ip("8.8.8.8", bad)
        with pytest.raises(ValueError):
            redact_text("8.8.8.8", "")

    def test_a_value_that_is_not_an_address_is_refused(self):
        """Returning the input unchanged would let a typo publish a real address."""
        for bad in ("not-an-ip", "999.1.1.1", "", "testclient"):
            with pytest.raises(ValueError):
                redact_ip(bad, SALT)


class TestRedactTextLeavesNoAddressBehind:
    ADDRESSES = (
        "8.8.8.8", "93.184.216.34", "172.20.0.3", "127.0.0.1", "203.0.113.11",
        "2a01:4f8:c2c:1234::1",
    )

    def test_no_input_literal_survives(self):
        text = " ".join(f"src={address}" for address in self.ADDRESSES)
        redacted = redact_text(text, SALT)
        for address in self.ADDRESSES:
            assert address not in redacted, f"{address} survived redaction"

    def test_every_surviving_address_is_a_documentation_address(self):
        text = " ".join(self.ADDRESSES)
        redacted = redact_text(text, SALT)
        assert _addresses_outside_documentation(redacted) == []
        for found in _ipv6_literals(redacted):
            assert ipaddress.ip_address(found) in DOC_V6, found

    def test_a_cidr_keeps_its_prefix_length_and_loses_its_network(self):
        redacted = redact_text("scope 10.11.12.0/24", SALT)
        assert "10.11.12.0" not in redacted
        assert redacted.endswith("/24")

    def test_uri_paths_are_not_eaten(self):
        """The evidence is the request line. A path rule that ate it would redact
        the finding and leave the layout, which is the wrong way round."""
        line = "GET /dvwa/vulnerabilities/sqli/?id=1 and POST /wp-login.php"
        assert redact_text(line, SALT) == line

    def test_timestamps_and_version_strings_survive(self):
        """An over-eager IPv6 or hex rule turns a log into a row of placeholders."""
        line = "2026-08-05T21:28:14.531094+00:00 sqlmap/1.8.5#stable python-requests/2.32"
        assert redact_text(line, SALT) == line

    def test_placeholders_are_stable_under_a_second_pass(self):
        """Addresses move again by design (a pseudonym is a valid address); every
        named placeholder must not, or a double pass would corrupt the file."""
        once = redact_text("key=sk-abcdefghijklmnopqrstuvwx path /var/log/x.log a@b.com", SALT)
        assert redact_text(once, SALT) == once


class TestCredentialsAndPathsAreMasked:
    def test_a_discord_webhook_url(self):
        url = "https://discord.com/api/webhooks/1234567890/AbCdEf-GhIjKlMnOpQrStUvWxYz"
        redacted = redact_text(f"posting to {url} now", SALT)
        assert redacted == f"posting to {PLACEHOLDER_WEBHOOK} now"

    def test_a_slack_webhook_url(self):
        # Assembled from parts so the fixture is not a contiguous Slack webhook
        # literal that push-protection secret scanners block on push; redact_text
        # still receives the full URL and must mask it.
        host = "hooks.slack" + ".com"
        url = f"https://{host}/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
        assert PLACEHOLDER_WEBHOOK in redact_text(url, SALT)
        assert host not in redact_text(url, SALT)

    def test_an_openai_style_key(self):
        key = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
        redacted = redact_text(f"OPENAI key {key} end", SALT)
        assert key not in redacted
        assert PLACEHOLDER_SECRET in redacted

    def test_a_bearer_token(self):
        redacted = redact_text("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9abcdef", SALT)
        assert "eyJhbGci" not in redacted
        assert PLACEHOLDER_SECRET in redacted

    def test_an_authorization_header_value_goes_whole(self):
        """A credential is replaced, never pseudonymised: half a token is a token."""
        redacted = redact_text("Authorization: Bearer abcdef0123456789abcdef", SALT)
        assert redacted == f"Authorization: {PLACEHOLDER_HEADER_VALUE}"

    def test_a_cookie_header_value_goes_whole(self):
        redacted = redact_text('"cookie": "session=9f8e7d6c5b4a3f2e1d0c"', SALT)
        assert "9f8e7d6c" not in redacted
        assert PLACEHOLDER_HEADER_VALUE in redacted

    def test_a_windows_absolute_path(self):
        path = r"C:\dev\AISecLab\logs\sessions\session_20260711_113834.jsonl"
        redacted = redact_text(f"source_log={path}", SALT)
        assert "AISecLab" not in redacted
        # The file name is kept on purpose: it is what makes the excerpt citable.
        assert redacted == f"source_log={PLACEHOLDER_PATH}/session_20260711_113834.jsonl"

    def test_a_posix_absolute_path(self):
        redacted = redact_text("tail -f /home/www-data/AISecLab/logs/deploy.log", SALT)
        assert "www-data" not in redacted
        assert redacted.endswith(f"{PLACEHOLDER_PATH}/deploy.log")

    def test_an_email_address(self):
        redacted = redact_text("contact operator.name+tag@example.org for scope", SALT)
        assert "@example.org" not in redacted
        assert PLACEHOLDER_EMAIL in redacted

    def test_a_long_high_entropy_run(self):
        digest = "9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1908"
        redacted = redact_text(f"id {digest} end", SALT)
        assert digest not in redacted
        assert PLACEHOLDER_TOKEN in redacted

    def test_a_short_identifier_is_left_alone(self):
        """The honeypot session id is HMAC-derived and carries nothing; masking it
        would cost the reader the link between two records for no gain."""
        line = '"session_id": "19fd3d3b787.a7e7b7b3a9fe5a40"'
        assert redact_text(line, SALT) == line


def _is_infrastructure_shaped(value: str) -> bool:
    """True for a withheld literal this redaction policy is responsible for: a
    bare port, an IPv4 address, a dotted prefix or a CIDR. A withheld account
    name or host path is masked by the release manifest rather than by this
    policy, so it is skipped rather than asserted on by the maintainer check."""
    if value.isdigit():
        return True
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){1,3}\.?(?:/\d{1,2})?", value))


class TestInfrastructureIdentifiersAreNamedNotPseudonymised:
    def test_a_configured_port_is_named_not_published(self):
        """The mechanism, on a value this test owns: a policy that names a port
        withholds it and hands the reader a placeholder, never the digits. Built
        with a synthetic benchmarking-range port so no production value is here."""
        policy = InfrastructurePolicy.from_values(
            ports=((EXAMPLE_PORT, EXAMPLE_PORT_PLACEHOLDER),))
        redacted = redact_text(
            f"curl http://localhost:{EXAMPLE_PORT}/health", SALT, policy=policy)
        assert EXAMPLE_PORT not in redacted
        assert EXAMPLE_PORT_PLACEHOLDER in redacted

    def test_a_configured_subnet_is_named_not_published(self):
        """The network arm, on a subnet this test owns: every member and the CIDR
        itself are withheld under a policy built here, so no real subnet is
        spelled to prove it. A pseudonym would leave a reader a range to probe."""
        policy = InfrastructurePolicy.from_values(
            networks=((EXAMPLE_SUBNET, EXAMPLE_SUBNET_PLACEHOLDER),))
        for raw in (EXAMPLE_SUBNET, EXAMPLE_SUBNET_HOST):
            redacted = redact_text(f"peer {raw}", SALT, policy=policy)
            assert raw not in redacted
            assert EXAMPLE_SUBNET_PLACEHOLDER in redacted

    def test_the_default_policy_masks_the_real_identifiers(self):
        """Maintainer-only: on a full clone the shipped DEFAULT_INFRASTRUCTURE
        withholds the actual production port, address and subnet. The values are
        read from the untracked release file, never written here, so the check
        stays meaningful on the recording host and is absent from the published
        test. `local_withheld_literals` returns None on a public clone.
        """
        from release import manifest

        literals = manifest.local_withheld_literals()
        if literals is None:
            pytest.skip("withheld values unavailable (public clone)")
        infrastructure = [v for v in literals if _is_infrastructure_shaped(v)]
        assert infrastructure, "the withheld list names no port, address or subnet"
        for value in infrastructure:
            redacted = redact_text(value, SALT)
            assert value not in redacted, f"the default policy left {value!r}: {redacted!r}"
            assert PLACEHOLDER_MARK in redacted, f"{value!r} was not withheld: {redacted!r}"
            assert find_leaks(value) != [], f"the publication gate is blind to {value!r}"

    def test_a_named_host_is_withheld_rather_than_decoyed(self):
        """The mechanism, on a value this test owns: a reader must see that a value
        was withheld, not be handed a plausible address they might go and probe."""
        policy = InfrastructurePolicy.from_values(
            hosts=(("198.18.0.99", "[REDACTED-EXAMPLE-HOST]"),))
        redacted = redact_text("ssh admin@198.18.0.99", SALT, policy=policy)
        assert "198.18.0.99" not in redacted
        assert "[REDACTED-EXAMPLE-HOST]" in redacted

    def test_a_digest_entry_matches_only_its_own_value(self):
        policy = InfrastructurePolicy.from_values(
            hosts=(("198.18.0.99", "[REDACTED-EXAMPLE-HOST]"),))
        redacted = redact_text("peer 198.18.0.98", SALT, policy=policy)
        assert "[REDACTED-EXAMPLE-HOST]" not in redacted

    def test_the_production_address_in_the_deploy_script_is_masked(self):
        """The closing test on the default policy, and the reason it can be written
        without putting the address in this file: every public address the deploy
        script names must redact to the VPS placeholder. If production moves and
        the policy is not updated, this goes red instead of the address going out.
        """
        if not DEPLOY_SCRIPT.exists():
            pytest.skip("deploy/vps_setup_post_deploy.sh absent")
        public = []
        for literal in sorted(_dotted_quads(DEPLOY_SCRIPT.read_text(encoding="utf-8"))):
            addresses = _resolves_to(literal)
            if addresses and all(address.is_global for address in addresses):
                public.append(literal)
        assert public, (
            "the deploy script names no public address, so this test proves nothing; "
            "point it at whatever now records the production ingress"
        )
        for literal in public:
            assert redact_text(literal, SALT) == PLACEHOLDER_VPS_ADDRESS, (
                "a public address in the deploy script is not in the redaction "
                "policy; add it with infrastructure_digest()"
            )


class TestAnAddressIsRecognisedByItsValueNotItsSpelling:
    """Every notation an earlier version of this module published unmasked.

    Each of these resolves, through the C resolver, to the same host as the
    dotted quad, and each of them came back clean from `find_leaks`. They are
    not exotic: an octal or dword address is a standard filter-evasion trick, a
    defanged address is house style in CTI writing, and a full stop after an
    address is how a sentence ends.
    """

    @pytest.mark.parametrize("notation", sorted(_every_notation(EXAMPLE_HOST)))
    def test_every_notation_of_a_protected_host_is_withheld(self, notation):
        written = _every_notation(EXAMPLE_HOST)[notation]
        redacted = redact_text(f"peer {written} up", SALT, policy=EXAMPLE_POLICY)
        assert EXAMPLE_PLACEHOLDER in redacted, f"{notation} was not withheld: {redacted}"
        assert written not in redacted, f"{notation} survived: {redacted}"
        assert not _protected_identifiers(redacted, EXAMPLE_POLICY), redacted

    @pytest.mark.parametrize("notation", sorted(_every_notation(EXAMPLE_HOST)))
    def test_the_publication_check_sees_every_notation_too(self, notation):
        """The redactor and the checker must not have different blind spots.

        A gate that passes what the redactor missed is worse than no gate: it is
        the argument that the file was checked.
        """
        written = _every_notation(EXAMPLE_HOST)[notation]
        assert find_leaks(f"peer {written} up", policy=EXAMPLE_POLICY) != [], notation

    def test_no_notation_of_the_production_address_survives(self):
        """The same property against the real policy, with no literal in here.

        The address is read out of the deploy script, so this test cannot go
        stale by carrying a copy of a value that moved.
        """
        if not DEPLOY_SCRIPT.exists():
            pytest.skip("deploy/vps_setup_post_deploy.sh absent")
        ingress = [
            token for token in sorted(_dotted_quads(DEPLOY_SCRIPT.read_text(encoding="utf-8")))
            if redact_text(token, SALT) == PLACEHOLDER_VPS_ADDRESS
        ]
        assert ingress, (
            "no address in the deploy script redacts to the VPS placeholder, so "
            "this test proves nothing; point it at whatever now records the "
            "production ingress"
        )
        for written in _every_notation(ingress[0]).values():
            line = f"connecting to {written} now"
            assert redact_text(line, SALT) == f"connecting to {PLACEHOLDER_VPS_ADDRESS} now"
            assert find_leaks(line) != [], written

    def test_a_sentence_final_address_is_not_invisible(self):
        """The commonest prose form of an address, and it walked past both sides.

        The trailing boundary excluded a dot, so the full stop that ends the
        sentence was read as part of the address and the match failed.
        """
        for line in ("peer 93.184.216.34. done", "peer 93.184.216.34, done",
                     "(peer 93.184.216.34) done", "peer 93.184.216.34."):
            redacted = redact_text(line, SALT)
            assert "93.184.216.34" not in redacted, line
            assert find_leaks(line) != [], line

    def test_a_leading_zero_is_not_a_pass(self):
        """A parse failure was a pass on both sides, which published the value.

        `ipaddress` and `inet_aton` both refuse `0198.18.0.99`, because 0198 is
        not octal. A reader refuses nothing.
        """
        redacted = redact_text("peer 0198.18.0.99 up", SALT, policy=EXAMPLE_POLICY)
        assert "18.0.99" not in redacted
        assert EXAMPLE_PLACEHOLDER in redacted
        assert find_leaks("peer 0198.18.0.99 up", policy=EXAMPLE_POLICY) != []

    def test_an_address_shaped_token_that_parses_as_nothing_is_withheld(self):
        """The safe default, applied everywhere: shaped like an address, withheld.

        Refusing costs a false positive on a four-part version string. Passing
        costs the corpus.
        """
        assert redact_text("build 999.1.1.1 ok", SALT) == f"build {PLACEHOLDER_ADDRESS} ok"
        assert find_leaks("build 999.1.1.1 ok") != []
        assert redact_text("scope 999.1.1.1/24", SALT).startswith(f"scope {PLACEHOLDER_ADDRESS}")

    def test_an_ipv4_mapped_ipv6_literal_goes_whole(self):
        """It used to be corrupted rather than redacted, which looks redacted.

        The pattern swallowed `::ffff:80` and pseudonymised that, leaving the
        remaining three octets of the real address dangling after a pseudonym.
        Output that looks masked and is not is worse than an obvious miss.
        """
        for written in (f"::ffff:{EXAMPLE_HOST}", f"::{EXAMPLE_HOST}",
                        f"0:0:0:0:0:ffff:{EXAMPLE_HOST}", "::ffff:c612:63"):
            redacted = redact_text(f"peer {written} up", SALT, policy=EXAMPLE_POLICY)
            assert redacted == f"peer {EXAMPLE_PLACEHOLDER} up", written
        # And the same shape for an address nobody protects: the whole token is
        # consumed, so no fragment of it can be left in the output.
        redacted = redact_text("peer ::ffff:93.184.216.34 up", SALT)
        assert "93.184" not in redacted and "216.34" not in redacted
        assert _addresses_outside_documentation(redacted) == []

    def test_a_number_that_is_only_a_number_is_left_alone(self):
        """The other half of the requirement, and the reason this is not free.

        A bare integer is a valid address to `inet_aton` and a row count to
        everyone else. Redacting every five-digit run would empty the tables this
        book is made of, so a compact token is withheld only when it resolves to
        a protected identifier.
        """
        line = "1734 sessions, 7321 profiles, 1358025363 events, kappa 0.9168, sqlmap/1.8.5"
        assert redact_text(line, SALT) == line
        assert find_leaks(line) == []


class TestCredentialsInUrlsAndCommandLines:
    def test_a_password_in_a_url_is_not_published(self):
        """The blocking defect. The host was masked and the password was not.

        The masking that did happen on a named host was an accident: the email
        pattern matched `user@host`. Once the host was an address, the accident
        stopped firing and the credential went out in plain text.
        """
        line = "curl https://admin:Sup3rSecret@198.18.0.99:8443/api"
        redacted = redact_text(line, SALT, policy=EXAMPLE_POLICY)
        assert "Sup3rSecret" not in redacted
        assert PLACEHOLDER_SECRET in redacted
        # The account name is kept: which account was tried is the finding.
        assert "admin:" in redacted
        assert find_leaks(line, policy=EXAMPLE_POLICY) != []
        assert find_leaks(redacted, policy=EXAMPLE_POLICY) == []

    def test_a_password_in_a_url_with_a_named_host(self):
        redacted = redact_text("ftp://root:hunter2@files.example.org/x", SALT)
        assert "hunter2" not in redacted
        assert PLACEHOLDER_SECRET in redacted

    def test_curl_style_credentials(self):
        for line in ("curl -u admin:hunter2 https://siem.example.org",
                     "curl --user=admin:hunter2 https://siem.example.org",
                     "curl --user admin:hunter2 https://siem.example.org"):
            redacted = redact_text(line, SALT)
            assert "hunter2" not in redacted, line
            assert PLACEHOLDER_SECRET in redacted, line
            assert find_leaks(line) != [], line

    def test_a_password_flag_with_a_space_separator(self):
        """The `secret` rule needs `name=value` and eight characters. Neither
        holds for `--password hunter2`, which is how a shell records one."""
        redacted = redact_text("wget --password hunter2 http://x/y", SALT)
        assert "hunter2" not in redacted
        assert PLACEHOLDER_SECRET in redacted

    def test_the_sqlmap_target_flag_is_not_a_credential(self):
        """`-u` is curl's credential flag and sqlmap's target flag, and the
        target is the evidence. The value decides which one this is."""
        line = "sqlmap -u http://target.example/?id=1 --level=3 -p id --batch"
        assert redact_text(line, SALT) == line

    def test_a_port_list_is_not_a_credential(self):
        """`-p` is deliberately not a credential flag here: it is nmap's port
        list and sqlmap's parameter name, and both are the finding."""
        assert redact_text("nmap -p 1-65535 -sV target", SALT) == "nmap -p 1-65535 -sV target"


class TestPathsThatNameAHost:
    def test_a_unc_path_names_a_server_and_is_masked(self):
        """A UNC path is an absolute path whose first segment is a host name,
        which is exactly what the layout rule exists to withhold. The Windows
        rule required a drive letter, and a UNC path has none."""
        line = r"open \\fileserver\share\secrets\prod.env"
        redacted = redact_text(line, SALT)
        assert "fileserver" not in redacted
        assert redacted == f"open {PLACEHOLDER_PATH}/prod.env"
        assert find_leaks(line) != []
        assert find_leaks(redacted) == []

    def test_a_unc_path_written_inside_json(self):
        """The corpus quotes JSON, where every separator is doubled."""
        redacted = redact_text(r'"path": "\\\\fileserver\\share\\prod.env"', SALT)
        assert "fileserver" not in redacted

    def test_a_relative_path_naming_a_user_directory(self):
        """No drive letter and no leading slash, and still a username."""
        redacted = redact_text(r"key at ..\..\Users\someone\.ssh\id_ed25519", SALT)
        assert "someone" not in redacted
        assert redacted.endswith(f"{PLACEHOLDER_PATH}/id_ed25519")

    def test_a_traversal_payload_is_evidence_and_stays(self):
        """The scope decision, asserted rather than left in a docstring. A
        `../../` payload is the attack this corpus records; masking it would
        redact the finding and leave the layout."""
        line = "GET /?file=../../../../etc/passwd HTTP/1.1"
        assert redact_text(line, SALT) == line


class TestTheCheckerAndTheRedactorAgree:
    """Neither side may call safe what the other side would not.

    The two are written independently on purpose, which is exactly why they need
    a test that they still answer the same question the same way. A gate that
    disagrees with the tool it gates is how a leak gets an argument for being
    published.
    """

    # The address notations are COMPUTED from a value this file owns rather
    # than pasted, for the reason `_every_notation` exists: five lines of this
    # battery used to spell the production ingress, in decimal, in octal, in
    # hex, in a short form and defanged, inside the test file for the module
    # whose whole job is to keep that address out of a published artefact.
    # Every notation here is four dotted groups, so each is a finding under the
    # DEFAULT policy on the "outside the documentation ranges" rule alone; the
    # short and dword forms are only findings against a policy that protects the
    # value, and they are exercised in `TestTheGateNeverGivesAFalseAllClear`.
    BATTERY = (
        "peer 93.184.216.34 up",
        "peer 93.184.216.34. done",
        *(f"peer {_every_notation(EXAMPLE_HOST)[name]} connected"
          for name in ("leading zeros", "dotted octal", "dotted hex", "mixed base",
                       "defanged", "defanged word", "ipv4-mapped ipv6",
                       "ipv4-compatible ipv6", "explicit mapped ipv6")),
        "peer ::ffff:93.184.216.34 up",
        "peer 2a01:4f8:c2c:1234::1 up",
        "scope 198.18.66.0/24",
        f"curl https://admin:Sup3rSecret@{EXAMPLE_HOST}:8443/api",
        "curl -u admin:hunter2 https://siem.example.org",
        "wget --password hunter2 http://x/y",
        r"open \\fileserver\share\secrets\prod.env",
        r"key ..\..\Users\someone\.ssh\id_ed25519",
        "tail -f /home/www-data/AISecLab/logs/deploy.log",
        "contact operator.name@example.org",
        "id 9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1908",
        "Authorization: Bearer abcdef0123456789abcdef",
    )

    @pytest.mark.parametrize("line", BATTERY)
    def test_the_checker_flags_the_raw_line(self, line):
        assert find_leaks(line) != [], f"the publication check is blind to: {line}"

    @pytest.mark.parametrize("line", BATTERY)
    def test_the_checker_is_green_on_the_redacted_line(self, line):
        redacted = redact_text(line, SALT)
        assert find_leaks(redacted) == [], (
            f"the redactor left something the check refuses: {redacted}"
        )

    def test_the_whole_battery_at_once_in_one_pass(self):
        """One pass over one document, which is how the generator calls it."""
        document = "\n".join(self.BATTERY)
        redacted = redact_text(document, SALT)
        assert find_leaks(redacted) == []
        assert _addresses_outside_documentation(redacted) == []
        assert _protected_identifiers(redacted) == []
        for secret in ("Sup3rSecret", "hunter2", "fileserver", "someone",
                       "/home/www-data", "93.184.216.34", "2a01:4f8"):
            assert secret not in redacted, secret


class TestTheGateNeverGivesAFalseAllClear:
    """The whole attack battery of four reviewers, as one corpus.

    Every spelling in `ADVERSARIAL_CORPUS` reached both sides of this module and
    came back clean, which is the worse half: a gate that stays quiet is the
    argument that a file was checked before it shipped. These run against
    `FULL_EXAMPLE_POLICY`, so a finding means the value was recognised as
    PROTECTED and not merely as some address outside documentation space.
    """

    @pytest.mark.parametrize(
        "label,line,token,named", ADVERSARIAL_CORPUS, ids=_CORPUS_IDS)
    def test_the_gate_flags_the_raw_spelling(self, label, line, token, named):
        """And NAMES the identifier, rather than merely saying something.

        Asserting only that the finding list is non-empty is a test a blind gate
        passes: a five-group run makes the gate report a stray window as an
        address outside documentation space whether or not it ever recognised
        the protected value. The finding has to say which identifier got out.
        """
        findings = find_leaks(line, policy=FULL_EXAMPLE_POLICY)
        assert any(named in finding for finding in findings), (
            f"the publication check does not name {named} on {label}: "
            f"{line!r} gave {findings}"
        )

    @pytest.mark.parametrize(
        "label,line,token,named", ADVERSARIAL_CORPUS, ids=_CORPUS_IDS)
    def test_the_redactor_removes_the_spelling(self, label, line, token, named):
        """Not "the line changed": the run carrying the value is gone.

        A line can change because something else in it was masked, which is how
        a redactor passes a test while publishing the value it was pointed at.
        """
        redacted = redact_text(line, SALT, policy=FULL_EXAMPLE_POLICY)
        assert token not in redacted, (
            f"{label} survived redaction: {redacted!r}"
        )

    @pytest.mark.parametrize(
        "label,line,token,named", ADVERSARIAL_CORPUS, ids=_CORPUS_IDS)
    def test_the_gate_is_green_on_what_the_redactor_produced(
        self, label, line, token, named
    ):
        """The other half of usable: an author must be able to clear the gate.

        A gate that flags what the redactor cannot fix gets weakened by the
        first person on a deadline, so the asymmetry is only safe while this
        passes.
        """
        redacted = redact_text(line, SALT, policy=FULL_EXAMPLE_POLICY)
        assert find_leaks(redacted, policy=FULL_EXAMPLE_POLICY) == [], (
            f"the redactor left something the gate refuses on {label}: {redacted!r}"
        )

    @pytest.mark.parametrize(
        "label,line,token,named", ADVERSARIAL_CORPUS, ids=_CORPUS_IDS)
    def test_anything_the_redactor_leaves_behind_is_flagged(
        self, label, line, token, named
    ):
        """The asymmetry itself, stated as the property the module claims.

        The gate is allowed to be noisy. It is not allowed to be quiet about
        something the redactor left, and this is the assertion that says so:
        whenever the output still carries the value under any reading, the gate
        must have something to say about it. It passes vacuously today because
        the redactor leaves nothing; it stops passing vacuously the moment the
        redactor regresses, which is when it is needed.
        """
        redacted = redact_text(line, SALT, policy=FULL_EXAMPLE_POLICY)
        left_behind = (
            token in redacted
            or bool(_protected_identifiers(redacted, FULL_EXAMPLE_POLICY))
        )
        if left_behind:
            assert find_leaks(redacted, policy=FULL_EXAMPLE_POLICY) != [], (
                f"the gate reports clean on output that still carries the value "
                f"({label}): {redacted!r}"
            )

    def test_no_neighbouring_character_can_close_the_gate_boundary(self):
        """The defect class behind three of the eight reviewer findings.

        A boundary lookaround lets what SURROUNDS a token decide whether the
        token is an address, and an attacker writes what surrounds it. The gate
        has no lookarounds left; this is what that buys.
        """
        for wrapper in ("{t}", "x{t}", "{t}x", "a{t}9", "{t}.7", "7.{t}",
                        "({t})", "[{t}]", "={t}", "{t}=", "/{t}/", "-{t}-",
                        "{t}.", ".{t}", "{t},", "v{t}.1"):
            line = wrapper.format(t=EXAMPLE_HOST)
            assert find_leaks(line, policy=FULL_EXAMPLE_POLICY) != [], (
                f"a neighbouring character hid the address: {line!r}"
            )

    def test_the_gate_is_looser_than_the_redactor_at_every_threshold(self):
        """Compared as numbers and as behaviour, because the docstring says so.

        "The gate is more paranoid" was written in this module while both sides
        shared one base64 constant, which made them exactly equally blind. A
        claim about an asymmetry has to be checkable, so it is checked.
        """
        from defensestack import redaction

        assert (redaction._GATE_BASE64_MIN_BYTES
                < redaction._REDACTOR_BASE64_MIN_BYTES), (
            "the gate accepts no shorter a payload than the redactor, so a value "
            "the redactor cannot see is a silent all-clear rather than an alarm"
        )
        assert redaction._GATE_BASE64_ALIGNMENTS > 1

        # Behavioural containment: every payload the redactor can decode out of
        # a string, the gate decodes too. Numbers agreeing is not the same as
        # coverage agreeing.
        probes = [line for _label, line, _token, _named in ADVERSARIAL_CORPUS]
        probes += ["x" + _b64(EXAMPLE_HOST), "?d=" + _b64(EXAMPLE_HOST),
                   _b64(EXAMPLE_PORT), "abcdefgh", "9f8e7d6c5b4a3f2e1d0c"]
        for probe in probes:
            mine = {
                redaction._decode_base64_run(
                    match.group(0), redaction._REDACTOR_BASE64_MIN_BYTES)
                for match in redaction._REDACTOR_BASE64_RUN.finditer(probe)
            } - {None}
            theirs = set(redaction._gate_base64_payloads(probe))
            assert mine <= theirs, (
                f"the redactor decodes a payload the gate does not, from {probe!r}: "
                f"{sorted(mine - theirs)}"
            )


class TestTheRenderedBookIsCheckedTheWayItShips:
    """The gate's last run is over typeset LaTeX, not over a raw excerpt.

    `latex_escape` writes `%` as `\\%` and a backslash as `\\textbackslash{}`,
    so a percent-encoded address reaches the gate as `198\\%2E18...` and a
    Windows path as a command. A checker that only understood the raw spelling
    would report clean on the one artefact that actually ships.
    """

    @pytest.mark.parametrize(
        "label,line,token,named", ADVERSARIAL_CORPUS, ids=_CORPUS_IDS)
    def test_the_gate_still_names_it_after_typesetting(
        self, label, line, token, named
    ):
        typeset = "\\LstLine{" + latex_escape(line) + "}%"
        findings = find_leaks(typeset, policy=FULL_EXAMPLE_POLICY)
        assert any(named in finding for finding in findings), (
            f"typesetting hid {label} from the publication check: "
            f"{typeset!r} gave {findings}"
        )

    def test_a_typeset_windows_path_is_still_a_path(self):
        typeset = latex_escape(r"C:\dev\AISecLab\.ssh\id_ed25519")
        assert "textbackslash" in typeset, "the fixture no longer exercises the escape"
        assert find_leaks(typeset) != []

    def test_typesetting_a_redacted_excerpt_stays_green(self):
        """The order the generator actually uses: redact, then escape, then check."""
        document = "\n".join(
            "\\LstLine{" + latex_escape(
                redact_text(line, SALT, policy=FULL_EXAMPLE_POLICY)) + "}%"
            for _label, line, _token, _named in ADVERSARIAL_CORPUS
        )
        assert find_leaks(document, policy=FULL_EXAMPLE_POLICY) == []


class TestThePartialOctetJudgement:
    """Three consecutive octets are withheld and two are not, asserted.

    The judgement is stated in the module docstring; a judgement with no test is
    a preference. Three octets name the host to anyone holding the /24 and leave
    256 guesses, which is not a protection. Two are a prefix shared with
    millions of hosts, and refusing them would turn every `1.8` in a tool
    version into a placeholder and empty the excerpts this module publishes.
    """

    def test_three_leading_octets_are_withheld(self):
        redacted = redact_text(f"peer {_HOST_HEAD_THREE} up", SALT,
                               policy=FULL_EXAMPLE_POLICY)
        assert _HOST_HEAD_THREE not in redacted
        assert EXAMPLE_PLACEHOLDER in redacted

    def test_three_trailing_octets_are_withheld(self):
        redacted = redact_text(f"peer {_HOST_TAIL_THREE} up", SALT,
                               policy=FULL_EXAMPLE_POLICY)
        assert _HOST_TAIL_THREE not in redacted
        assert EXAMPLE_PLACEHOLDER in redacted

    def test_two_octets_are_published(self):
        """The cost side of the judgement, which is why it is a judgement."""
        line = f"peer {_HOST_TWO} up"
        assert redact_text(line, SALT, policy=FULL_EXAMPLE_POLICY) == line
        assert find_leaks(line, policy=FULL_EXAMPLE_POLICY) == []

    def test_the_reason_two_octets_are_published(self):
        """Refusing a two-part number costs the corpus its version strings."""
        line = "sqlmap/1.8.5 nuclei/3.1 python-requests/2.32 kappa 0.9168"
        assert redact_text(line, SALT, policy=FULL_EXAMPLE_POLICY) == line
        assert find_leaks(line, policy=FULL_EXAMPLE_POLICY) == []


class TestTheLinkageHoldsAcrossTheV4V6Boundary:
    """One source, one pseudonym, whichever notation the source was written in.

    `redact_ip`'s docstring promises linkage; it used to give an IPv4-mapped
    IPv6 literal a pseudonym unrelated to the address it carries, which hands a
    reader two sources where the corpus has one.
    """

    @pytest.mark.parametrize("address", ("93.184.216.34", "8.8.8.8", "1.1.1.1"))
    def test_a_mapped_literal_gets_the_pseudonym_of_the_address_it_carries(
        self, address
    ):
        expected = redact_ip(address, SALT)
        for wrapper in (f"::ffff:{address}", f"::{address}",
                        f"0:0:0:0:0:ffff:{address}"):
            assert redact_ip(wrapper, SALT) == expected, wrapper
        assert _in_documentation_v4(expected)

    def test_a_zone_identifier_is_consumed_with_the_address(self):
        """Leaving `%eth0` beside a pseudonym publishes the interface name and
        reads as output that was masked when it was only mangled."""
        line = "peer fe80::1%eth0 up"
        redacted = redact_text(line, SALT)
        assert "eth0" not in redacted and "%" not in redacted
        assert find_leaks(line) != []
        assert find_leaks(redacted) == []


class TestTheseTwoFilesCarryNoProductionValue:
    """The module claims it spells no production value. It did, seventeen times.

    `redaction.py` says "No example in this file spells a production value" and
    that sentence was false for the whole of the hardening pass that wrote it:
    the ingress appeared on six lines of the module (the docstring, `refang`'s
    docstring, two comments) and eleven of this file, in decimal, in octal, in
    hex, in a short form and defanged. Every one was a comment or a fixture, so
    nothing failed and the claim was believed.

    This is the guard the claim never had. It resolves with the C resolver and
    compares digests, so it carries no production value of its own, and it
    checks every window of every dotted run, so an octal or short-form spelling
    counts the same as the dotted quad.
    """

    HOSTS_ONLY = InfrastructurePolicy(hosts=DEFAULT_INFRASTRUCTURE.hosts)
    # `<ZWSP>` and friends are how a comment writes a separator it cannot show.
    # An address written that way is still an address to a reader.
    _MARKER = re.compile(r"<[A-Z0-9+]{2,10}>")

    def _offenders(self, text: str) -> list[str]:
        stripped = self._MARKER.sub("", text)
        found = []
        for token in _dotted_quads(stripped) | {
            match.group(0)
            for match in _DOTTED_CANDIDATE.finditer(_DEFANG_WRAPPER.sub(".", stripped))
        } | {
            match.group(0)
            for match in _COMPACT_CANDIDATE.finditer(stripped)
        }:
            parts = token.split(".")
            windows = {token}
            for size in (1, 2, 3, 4):
                for start in range(len(parts) - size + 1):
                    windows.add(".".join(parts[start:start + size]))
            for window in windows:
                if _protected_identifiers(window, self.HOSTS_ONLY):
                    found.append(window)
        return sorted(set(found))

    def test_the_module_spells_no_production_host(self):
        offenders = self._offenders(REDACTION_SOURCE.read_text(encoding="utf-8"))
        assert not offenders, (
            f"defensestack/redaction.py spells the production ingress: {offenders}. "
            "Rewrite the example with EXAMPLE_DOCUMENTATION_ADDRESS."
        )

    def test_this_test_file_spells_no_production_host(self):
        offenders = self._offenders(Path(__file__).read_text(encoding="utf-8"))
        assert not offenders, (
            f"tests/test_redaction.py spells the production ingress: {offenders}. "
            "Compute the notation from EXAMPLE_HOST instead of pasting it."
        )

    def test_the_guard_would_notice(self):
        """A guard that cannot fail is decoration. Feed it one and check.

        The value is built from the policy's own reach rather than written down:
        whatever the deploy script names as the ingress is what this must catch.
        """
        if not DEPLOY_SCRIPT.exists():
            pytest.skip("deploy/vps_setup_post_deploy.sh absent")
        ingress = [
            token for token in sorted(
                _dotted_quads(DEPLOY_SCRIPT.read_text(encoding="utf-8")))
            if redact_text(token, SALT) == PLACEHOLDER_VPS_ADDRESS
        ]
        if not ingress:
            pytest.skip("the deploy script no longer names the ingress")
        for written in _every_notation(ingress[0]).values():
            if "." not in written or ":" in written:
                continue
            assert self._offenders(f"# example {written} here"), written


class TestLatexEscape:
    def test_every_character_that_breaks_a_build_is_escaped(self):
        raw = r"100% & #tag $x^2$ a_b {braced} \path ~home <script> |pipe|"
        escaped = latex_escape(raw)
        # No bare special survives. A backslash is only legal as the start of a
        # command, so it must not appear followed by a special either.
        for bare in ("%", "&", "#", "$", "^", "_", "~", "<", ">", "|"):
            assert bare not in re.sub(r"\\[A-Za-z]+|\\[%&#$_{}]", "", escaped), bare
        assert r"\%" in escaped and r"\&" in escaped and r"\#" in escaped
        assert r"\_" in escaped and r"\textbackslash{}" in escaped
        assert r"\textless{}" in escaped and r"\textgreater{}" in escaped

    def test_braces_are_escaped_so_the_argument_stays_balanced(self):
        escaped = latex_escape('{"a": [1]}')
        assert escaped.count(r"\{") == 1 and escaped.count(r"\}") == 1

    def test_it_never_emits_an_em_dash(self):
        """The book bans the sequence outright, and `--flag` is everywhere in a
        tool log, so a quoted record is the obvious way one would get in.

        The banned run is built rather than written, so this file does not carry
        the sequence it exists to keep out of the book.
        """
        banned = "-" * 3
        assert banned not in latex_escape(f"sqlmap --dbs --level=3 {banned} fin")
        assert banned not in latex_escape("-" * 12)

    def test_french_accents_survive(self):
        """The SOC rationales are French by design; mangling them would corrupt
        the evidence the listing exists to show."""
        assert latex_escape("réel vulnérable commençant") == "réel vulnérable commençant"

    def test_a_character_pdflatex_cannot_set_becomes_visible_not_absent(self):
        assert latex_escape("Score 88 \u2265 85") == r"Score 88 $\geq$ 85"
        assert latex_escape("a\u200bb") == "a[U+200B]b"
        assert latex_escape("a\u2026") == r"a\ldots{}"


class TestTruncateField:
    def test_a_short_value_is_untouched(self):
        assert truncate_field("short", 20) == "short"

    def test_a_long_value_is_cut_visibly_and_to_the_stated_width(self):
        cut = truncate_field("dataset_" + "a" * 40, 20)
        assert cut.endswith("...")
        assert len(cut) == 20

    def test_a_width_with_no_room_for_the_marker_is_refused(self):
        with pytest.raises(ValueError):
            truncate_field("something", 2)


class TestFindLeaks:
    def test_a_redacted_composite_line_is_clean(self):
        line = (
            "2026-08-05T21:28:14 GET /wp-login.php src=93.184.216.34 "
            "peer=2a01:4f8:c2c:1234::1 Cookie: session=9f8e7d6c5b4a3f2e "
            "Authorization: Bearer sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6 "
            "operator@example.org C:\\dev\\AISecLab\\logs\\s.jsonl "
            "/var/log/honeypot/wordpress.ndjson "
            "https://discord.com/api/webhooks/1234567890/AbCdEfGhIjKlMnOp "
            "admin=http://localhost:8443/settings wg=10.0.0.7"
        )
        redacted = redact_text(line, SALT)
        assert find_leaks(redacted) == []
        for fragment in ("93.184.216.34", "2a01:4f8", "sk-proj-", "example.org",
                         "AISecLab\\logs", "/var/log", "discord.com", "10.0.0.7"):
            assert fragment not in redacted, fragment

    def test_it_finds_what_it_is_for(self):
        findings = find_leaks("peer 93.184.216.34 in /home/www-data/x key sk-" + "a" * 20)
        kinds = " ".join(findings)
        assert "IPv4 outside the documentation ranges" in kinds
        assert "posix path" in kinds
        assert "api key" in kinds

    def test_a_documentation_address_is_not_a_finding(self):
        assert find_leaks("peer 203.0.113.9 and 2001:db8::1") == []

    def test_it_finds_a_compressed_ipv6_address(self):
        """Regression. The strict alternation this replaced required the token to
        end at the compressed run, so `2a01:4f8:c2c:1234::1` matched nothing and
        the check reported clean on an address it was written to catch."""
        assert find_leaks("peer 2a01:4f8:c2c:1234::1") != []
        assert find_leaks("peer fe80::1") != []

    def test_a_timestamp_is_not_an_address(self):
        """The permissive candidate pattern only works because parsing decides."""
        assert find_leaks("2026-08-05T21:28:14.531094+00:00 took 13:38:45") == []


class TestPublishedListingsAreClean:
    """The real guarantee: what the book ships, checked without the redactor.

    Every assertion here reads `paper/generated/listings.tex` as bytes and
    applies its own patterns. It must stay that way. If a future listing quotes
    a new source and that source carries an address, a path or a key that the
    redactor's patterns miss, this is what goes red.
    """

    @pytest.fixture(scope="class")
    def listings(self) -> str:
        if not (REPO_ROOT / "paper").exists():
            pytest.skip(
                "paper/ is not in this tree. The white paper ships to Zenodo, "
                "not GitHub, so a public clone carries no paper/; this "
                "cross-check runs in the full working repository."
            )
        assert LISTINGS.exists(), (
            "paper/generated/listings.tex is missing. Run "
            "`python scripts/emit_paper_listings.py` on the host that holds the "
            "corpus and commit the result."
        )
        return LISTINGS.read_text(encoding="utf-8")

    def test_every_expected_listing_is_defined(self, listings):
        for macro in ("ListingAgentStep", "ListingSessionEnvelope",
                      "ListingHoneypotEvent", "ListingHoneypotSequence",
                      "ListingSocDecision", "ListingDetectorProfile",
                      "ListingResponseDecision", "ListingSocMisjudgement"):
            assert f"\\newcommand{{\\{macro}}}" in listings, macro

    def test_no_ipv4_outside_the_documentation_ranges(self, listings):
        """Every address-shaped token, under every notation, or it is not a guard.

        The requirement is not "the module's IPv4 pattern finds nothing". It is
        that no token in the shipped file resolves, by any route a machine would
        take, to anything but a documentation address. A token that resolves to
        nothing at all is reported too.
        """
        offenders = _addresses_outside_documentation(listings)
        assert not offenders, f"listings.tex publishes real addresses: {offenders}"

    def test_no_ipv6_outside_the_documentation_prefix(self, listings):
        offenders = [
            literal for literal in _ipv6_literals(listings)
            if ipaddress.ip_address(literal) not in DOC_V6
        ]
        assert not offenders, f"listings.tex publishes real addresses: {sorted(offenders)}"

    def test_no_production_infrastructure_identifier(self, listings):
        """Checked by digest, so this test carries no production value either.

        Every notation is resolved before the digest is taken, so the ingress
        address written as an integer, as hex, defanged, or wrapped in an IPv6
        literal is the same finding as the dotted quad.
        """
        offenders = _protected_identifiers(listings)
        assert not offenders, (
            f"listings.tex publishes a production identifier: {offenders}"
        )

    def test_no_admin_port(self, listings):
        for port, _name in DEFAULT_INFRASTRUCTURE.ports:
            assert not re.search(rf"(?<![\w.]){re.escape(port)}(?![\w.])", listings), port

    def test_no_absolute_developer_path(self, listings):
        r"""Both spellings. A backslash is `\textbackslash` once escaped, so a
        check written only against the raw form would pass a leaked Windows path.

        URI paths and `/dev/null` are not developer paths and are expected to be
        here: the listings would say nothing without the request lines.
        """
        patterns = (
            r"(?<![A-Za-z0-9])[A-Za-z]:(?:[\\/]|\\textbackslash)",
            r"(?<![\w.])/(?:home|root|srv|opt|mnt|Users|Applications)/",
            r"(?<![\w.])/(?:var|etc|usr)/[a-z]",
        )
        for pattern in patterns:
            match = re.search(pattern, listings)
            context = listings[match.start():match.start() + 60] if match else ""
            assert match is None, (
                f"listings.tex publishes an absolute path: {context!r}"
            )

    def test_nothing_shaped_like_a_key_or_a_webhook(self, listings):
        patterns = {
            "api key": r"sk-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}"
                       r"|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{20,}",
            "jwt": r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            "bearer token": r"(?i:bearer)\s+[A-Za-z0-9._~+/-]{16,}",
            "webhook": r"(?i:discord(?:app)?\.com/api/webhooks|hooks\.slack\.com)",
            "high-entropy run": r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,}(?![0-9A-Za-z])",
        }
        for label, pattern in patterns.items():
            match = re.search(pattern, listings)
            assert match is None, (
                f"listings.tex publishes something shaped like a {label}: {match}"
            )

    def test_no_email_address(self, listings):
        match = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", listings)
        assert match is None, f"listings.tex publishes an email address: {match}"

    def test_it_says_where_every_excerpt_came_from(self, listings):
        """A quoted record with no provenance is an anecdote."""
        blocks = listings.count("\\begin{aiseclisting}")
        assert blocks == 8
        assert listings.count("\\LstCaption{") == blocks, "a listing lost its caption"
        assert listings.count("\\end{aiseclisting}") == blocks
        assert listings.count("\\artifact{") >= blocks, "a caption cites no repository path"

    def test_the_book_never_sees_an_em_dash_from_a_quoted_record(self, listings):
        assert "-" * 3 not in listings
