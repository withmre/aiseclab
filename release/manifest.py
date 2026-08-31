"""The public surface of the open-source release, declared rather than assumed.

Appendix B of the white paper publishes a release decision field by field, and
says of it that "a claim that something was withheld is worth what the reason
behind it is worth". This module is that table turned into something a test can
read, so the release and the paper cannot drift apart: publishing a tree that
carries what the appendix says is withheld would make a published table false.

Three rows of that table are what this module guards, because they are the ones
a source tree leaks by accident rather than by decision:

  the laboratory's ingress address, its administrative port and its
  administrative subnet, withheld because publishing them publishes the attack
  surface of the instrument itself;

  absolute paths on the recording host, withheld because they disclose the
  layout of the server rather than anything about an actor.

PUBLIC_SURFACE is a ratchet, not a wish. It lists the areas that pass the gate
today; each release lot cleans one more area and moves it in. PENDING carries
the areas the paper points a reader at but that are not clean yet, each with the
reason it is still out, and it may only shrink.

The gate deliberately holds no copy of the withheld values. A test that greps
for the laboratory's address would itself publish the laboratory's address, so
the checks here are structural: any public address that is not explained, any
absolute path on a recording host. The exact literals live in an untracked
release/withheld.local.txt on the maintainer's machine and are read from there
when it exists (see release/README.md).
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Areas that pass the gate today and are part of the release. Every entry was
# measured clean under the rules below before it was written here.
PUBLIC_SURFACE: tuple[str, ...] = (
    # The white paper is published on Zenodo only, not on GitHub. That is a
    # deliberate decision to keep the LaTeX sources off the public repository:
    # the six PDFs carry the work, the Creative Commons Attribution licence
    # protects it, and the sources add nothing a reader of the code needs. So
    # paper/ is excluded here even though the paper cites some of its own build
    # machinery; those citations resolve against the Zenodo record rather than
    # this tree. The paper's generators and its paper-only tests follow it out,
    # through EXCLUDED_GLOBS below.
    "analyzer/**",
    "attacker/**",
    "defensestack/**",
    "scripts/**",
    "tests/**",
    "data/**",
    "honeypot/**",
    "docker/honeypot-wordpress/**",
    "docs/results/**",
    "docs/rd_ia/09_SOC_Playbooks/**",
    "docs/phase1_findings.md",
    "docs/rd_ia/05_Recherche_Scientifique/**",
    "README.md",
    "README.fr.md",
    "AGENTS.md",
    "LICENSE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "CITATION.cff",
    "release/**",
    # A reader has to be able to install, configure and see the CI the setup
    # docs point at. Each of these is leak-clean (no address, host path or
    # withheld literal) and is named by a shipped document. The deploy
    # workflows stay out, so .github is enumerated file by file rather than
    # by a glob.
    "requirements.txt",
    "requirements.lock",
    ".env.example",
    "docker-compose.yml",
    ".github/workflows/ci.yml",
    ".github/dependabot.yml",
    # Root modules and config the tree does not work without. project_paths is
    # imported by nearly every module (from project_paths import load_env), so
    # a clone that omits it cannot import anything; pytest.ini and the ignore /
    # attributes files let a clone run its tests and build its images cleanly.
    # DATASHEET is the released dataset's public datasheet. Deliberately NOT
    # here: CLAUDE.md (carries the withheld address, port and host path);
    # LEGAL_AND_DATA_GOVERNANCE.md (the internal record mapping the production
    # host's weaknesses in one file, pinned out by
    # test_the_governance_record_is_not_in_the_public_surface - the public form
    # is the personal-data section of SECURITY.md); docker-compose.override.yml
    # (a local operational auto-merge that would run the attacker daemon on a
    # bare `docker-compose up`).
    "project_paths.py",
    "pytest.ini",
    ".gitignore",
    ".gitattributes",
    ".dockerignore",
    "DATASHEET.md",
    # The attacker and logger build files docker-compose.yml names, so the
    # documented `docker-compose up --build` quickstart works from a clone.
    # All three are leak-clean; every file attacker.Dockerfile COPYs is already
    # in the surface. docker/port-monitor/ stays out: its install.sh and unit
    # carry the withheld host path.
    "docker/attacker.Dockerfile",
    "docker/attacker.lock",
    "docker/logger.Dockerfile",
)

# Paths a broad PUBLIC_SURFACE glob would otherwise pull in but that follow the
# white paper to Zenodo rather than to GitHub: the generators that build the
# document and the tests that only test the document. Kept as an explicit list
# so a single scripts/** or tests/** entry need not be enumerated file by file.
EXCLUDED_GLOBS: tuple[str, ...] = (
    "scripts/build_paper.py",
    "scripts/emit_paper_*.py",
    "scripts/capture_console_figures.py",
    "tests/test_paper_*.py",
    "tests/test_published_figures.py",
    "tests/test_generated_prose_direction.py",
    "tests/test_response_listing_threshold.py",
    "tests/test_positioning_literature.py",
)

# Internal working notes that a directory glob pulls in but that are project
# management rather than anything a reader of the released code needs: a status
# board, the research-vault index, a benchmark plan, superseded phase-1 notes.
# Excluded from the release but, unlike the paper machinery above, still run
# through the citation and leak checks, so excluding one the paper cites fails
# the gate rather than hiding a dead pointer.
INTERNAL_ONLY_GLOBS: tuple[str, ...] = (
    "docs/rd_ia/05_Recherche_Scientifique/Methodologie/Livrables_Attendus_Detailles.md",
    "docs/rd_ia/05_Recherche_Scientifique/Methodologie/Benchmark_Multi_Modeles.md",
    "docs/rd_ia/05_Recherche_Scientifique/Methodologie/Livre_Blanc_Phase1.md",
)

# Cited by the paper, not clean yet. Each entry names the lot that will move it
# into PUBLIC_SURFACE and what stands in the way. This mapping may only lose
# entries: a release that ends with anything left here is a release that breaks
# a citation.
#
# Empty since lot 3. defensestack/, scripts/ and tests/ were cleaned of the
# withheld administrative port, WireGuard subnet and recording-host paths and
# moved into PUBLIC_SURFACE: redaction.py now holds the port and subnet as
# digests (like the ingress address), the runtime modules read them from
# AISEC_SIEM_PORT / PORT_MONITOR_LOG, the scripts derive the repo root from
# __file__, and the tests prove the machinery on synthetic values or derive the
# real ones from the excluded deploy/ tree and skip in a public clone.
PENDING: dict[str, str] = {}

# A public address is a leak unless there is a reason for it. Each entry is a
# third party the corpus or a playbook names on purpose.
ALLOWED_PUBLIC_ADDRESSES: dict[str, str] = {
    "162.142.125.0/24": "Censys scanner range, named by SOP_Scanners_Legitimes",
    "167.94.138.0/24": "Censys scanner range, named by SOP_Scanners_Legitimes",
    "103.21.244.0/22": "Cloudflare range, named by SOP_Scanners_Legitimes",
    "103.22.200.0/22": "Cloudflare range, named by SOP_Scanners_Legitimes",
    "100.100.100.200/32": "Alibaba cloud metadata endpoint, named by SOP_SSRF",
    "140.82.112.0/20": "GitHub webhook source range, checked by the deploy hook",
    "143.55.64.0/20": "GitHub webhook source range, checked by the deploy hook",
    "192.30.252.0/22": "GitHub webhook source range, checked by the deploy hook",
    "185.199.108.0/22": "GitHub webhook source range, checked by the deploy hook",
    # The research-scanner ranges scripts/whitelist_research_scanners.py exempts
    # from blocking. They name their operator, none of them covers the
    # laboratory's own address, and the script that holds them is the reason
    # they are in the tree at all.
    "167.94.145.0/24": "Censys scanner range, whitelisted by whitelist_research_scanners",
    "167.94.146.0/24": "Censys scanner range, whitelisted by whitelist_research_scanners",
    "167.248.133.0/24": "Censys scanner range, whitelisted by whitelist_research_scanners",
    "199.45.154.0/24": "Censys scanner range, whitelisted by whitelist_research_scanners",
    "199.45.155.0/24": "Censys scanner range, whitelisted by whitelist_research_scanners",
    "66.240.192.0/18": "Shodan scanner range, whitelisted by whitelist_research_scanners",
    "71.6.128.0/17": "Shodan scanner range, whitelisted by whitelist_research_scanners",
    "80.82.77.0/24": "Shodan scanner range, whitelisted by whitelist_research_scanners",
    "82.221.105.0/24": "Shodan scanner range, whitelisted by whitelist_research_scanners",
    "89.248.165.0/24": "Shodan scanner range, whitelisted by whitelist_research_scanners",
    "89.248.167.0/24": "Shodan scanner range, whitelisted by whitelist_research_scanners",
    "198.20.69.0/24": "Shodan scanner range, whitelisted by whitelist_research_scanners",
    "66.132.128.0/17": "Palo Alto Xpanse scanner range, whitelisted by the same script",
    "198.235.24.0/24": "internet census scanner range, whitelisted by the same script",
    "205.210.31.0/24": "internet census scanner range, whitelisted by the same script",
    "147.185.132.0/24": "internet census scanner range, whitelisted by the same script",
}

# Private space is not automatically innocent, and treating it as such left one
# of the three withheld identifiers with no structural detector at all: the
# administrative subnet is a private range, so `is_private` answered True for it
# and the gate saw nothing. Each private range below is declared with its
# reason. 10.0.0.0/8 is deliberately absent, and that absence is what gives the
# administrative subnet a detector which names it nowhere. Measured before the
# change: no address in 10.0.0.0/8 appears anywhere in the public surface.
ALLOWED_PRIVATE_ADDRESSES: dict[str, str] = {
    "127.0.0.0/8": "loopback identifies no host",
    "169.254.0.0/16": "link-local, including the cloud metadata endpoint the SOPs name",
    "172.16.0.0/12": "docker bridge space, including the two laboratory networks the paper describes",
    "192.168.0.0/16": "the generic home-network example space",
    "198.18.0.0/15": "RFC 2544 benchmarking range, used by the redaction fixtures",
    "192.0.2.0/24": "RFC 5737 documentation range, TEST-NET-1",
    "198.51.100.0/24": "RFC 5737 documentation range, TEST-NET-2, used by the paper's excerpts",
    "203.0.113.0/24": "RFC 5737 documentation range, TEST-NET-3",
    "255.255.255.255/32": "the broadcast address",
}

# Values used as test fixtures, allowed under tests/ and nowhere else. They are
# declared rather than migrated to a documentation range because their digits
# carry the intent of the test that uses them: test_lab_profile_exclusion and
# test_pbq1_h1_baseline pick addresses that are public despite a 172. prefix to
# prove the laboratory-network check does range arithmetic and not a string
# match, and the 1.2.3.4 family is chosen so that one value is a prefix of
# another. Rewriting them would leave the tests green and empty.
FIXTURE_ADDRESSES: dict[str, str] = {
    "1.2.3.4": "generic fixture, and the short arm of the prefix pair below",
    "1.2.3.45": "prefix trap: a string match on 1.2.3.4 would swallow it",
    "11.2.3.4": "prefix trap: a string match on 1.2.3.4 would swallow it",
    "8.8.8.8": "Google public resolver, a recognisable non-laboratory address",
    "1.1.1.1": "Cloudflare public resolver, used as a stable fixture",
    "1.1.1.2": "arbitrary distinct fixture",
    "1.1.1.3": "arbitrary distinct fixture",
    "1.1.1.4": "arbitrary distinct fixture",
    "1.1.1.5": "arbitrary distinct fixture",
    "1.1.1.6": "arbitrary distinct fixture",
    "2.2.2.2": "arbitrary distinct fixture",
    "3.3.3.3": "arbitrary distinct fixture",
    "5.5.5.5": "arbitrary distinct fixture",
    "5.6.7.8": "arbitrary distinct fixture",
    "6.6.6.6": "arbitrary distinct fixture",
    "7.7.7.7": "arbitrary distinct fixture",
    "9.9.9.9": "Quad9 public resolver, used as a stable fixture",
    "93.184.216.34": "the documented address of example.com",
    "66.249.66.1": "Googlebot, in the legitimate-crawler tests",
    "45.9.148.1": "attacker-shaped fixture with no referent",
    "45.148.10.5": "attacker-shaped fixture with no referent",
    "91.92.47.6": "attacker-shaped fixture with no referent",
    # Public despite a 172. prefix. test_lab_profile_exclusion and
    # test_pbq1_h1_baseline use these to prove the laboratory-network check does
    # range arithmetic: a string match on "172." or "172.18" would swallow them.
    "172.32.0.1": "just outside 172.16/12, the arithmetic proof",
    "172.104.1.1": "public despite the 172. prefix",
    "172.104.58.37": "public despite the 172. prefix",
    "172.172.1.1": "public despite the 172. prefix",
    "172.172.87.64": "public despite the 172. prefix",
    "172.180.0.3": "public despite the 172.18 prefix, the string-match refutation",
    "172.182.0.9": "public despite the 172. prefix",
    "172.185.24.228": "public despite the 172. prefix",
    # Private fixtures in 10/8, enumerated one by one rather than allowed as a
    # range. The administrative subnet lives in 10/8 too, and enumerating is
    # what keeps it the only address there the gate still refuses.
    "10.0.0.1": "generic private fixture",
    "10.0.0.2": "generic private fixture",
    "10.0.0.3": "generic private fixture",
    "10.0.0.5": "generic private fixture",
    "10.0.0.7": "generic private fixture",
    "10.0.0.9": "generic private fixture",
    "10.0.0.10": "generic private fixture",
    "10.0.1.1": "generic private fixture",
    "10.0.2.1": "generic private fixture",
    "10.10.0.11": "generic private fixture",
    "10.11.12.0": "generic private fixture",
}

# Not preceded by a letter, a slash or a comparison operator: "Chrome/124.0.0.0"
# is a user agent and "click-plugins==1.1.1.2" is a package version, and neither
# is an address. Both are in the tree today.
_ADDRESS = re.compile(r"(?<![A-Za-z0-9/=~<>._-])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")

# An absolute path on a machine that recorded the corpus. The pattern is broad
# on purpose, so it trips on a home directory it has never seen; what keeps it
# usable is that an exception has to be written down.
_HOST_PATH = re.compile(r"/home/[a-z][a-z0-9_-]*|[A-Z]:\\Users\\[A-Za-z0-9_]+")

# Paths the pattern matches that are not on a recording host. Each is a target
# or an example rather than this laboratory's own layout, which is the only
# thing appendix B withholds under that row.
ALLOWED_HOST_PATHS: dict[str, str] = {
    "/home/www-data": (
        "a generic web-server account on an attack target, quoted in an "
        "attack-technique note beside a key marked FAKE_KEY_FOR_RESEARCH"
    ),
}

# Git bookkeeping rather than content. The application creates its data
# directory itself and tolerates a missing log directory, so a placeholder that
# exists only to make git carry an empty folder has no job in a release.
EXCLUDED_NAMES = {".gitkeep"}

_BINARY_SUFFIXES = {
    ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf",
    ".otf", ".zip", ".gz", ".joblib", ".db", ".pyc",
}


class GitUnavailable(RuntimeError):
    """git could not list the tree, so what a release would publish is unknown."""


def tracked_files() -> list[str]:
    """Every file git tracks, which is the only thing a release can publish.

    This has to come from git rather than from a walk of the filesystem. A walk
    would read the untracked runtime artifacts that sit in `data/` on the
    recording host, which hold real attacker addresses and which no release
    would ever publish: the gate would go red for a correct reason about the
    wrong files.

    git is not usable everywhere. The pre-deploy gate builds a candidate
    worktree as root and then drops privileges, and git refuses a repository
    owned by another user with exit 128. That is an environment property, not a
    finding, so it is raised as its own exception and the tests decide what it
    means where they run.
    """
    try:
        out = subprocess.run(
            ["git", "ls-files"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise GitUnavailable(str(exc)) from exc
    return out.stdout.split()


def is_release_host() -> bool:
    """Whether this machine is the one a release is packaged from.

    The exact-literal file is the mark: it exists only where there is a
    laboratory to protect. On that machine the gate must be fully armed and a
    git failure is a failure; anywhere else it has nothing to guard.
    """
    return (REPO_ROOT / "release" / "withheld.local.txt").exists()


def _matches(path: str, pattern: str) -> bool:
    """Whether `path` is covered by `pattern`.

    A citation can name a directory rather than a file, so `data` is covered by
    `data/**` as well as `data/pbq1_h2_inputs.json` is.
    """
    if pattern.endswith("/**"):
        prefix = pattern[:-3]
        return path == prefix or path.startswith(prefix + "/")
    if "*" in pattern:
        return fnmatch.fnmatchcase(path, pattern)
    return path == pattern


def is_paper_machinery(path: str) -> bool:
    """Whether a path is the white paper or a file that exists only to serve it.

    The paper ships to Zenodo, not GitHub, so its sources, its generators and
    its own test files stay out of the public tree even where a directory glob
    would otherwise include them.
    """
    if path == "paper" or path.startswith("paper/"):
        return True
    return any(_matches(path, g) for g in EXCLUDED_GLOBS)


def in_surface(path: str) -> bool:
    if is_paper_machinery(path):
        return False
    if any(_matches(path, g) for g in INTERNAL_ONLY_GLOBS):
        return False
    return any(_matches(path, p) for p in PUBLIC_SURFACE)


def is_pending(path: str) -> bool:
    return any(_matches(path, p) for p in PENDING)


def public_surface_files() -> list[str]:
    return [
        f for f in tracked_files()
        if in_surface(f)
        and Path(f).name not in EXCLUDED_NAMES
        and Path(f).suffix.lower() not in _BINARY_SUFFIXES
    ]


def _in_any(address: ipaddress.IPv4Address, networks) -> bool:
    return any(address in ipaddress.IPv4Network(net) for net in networks)


def _explained(address: ipaddress.IPv4Address, path: str | None = None) -> bool:
    if address.is_multicast or address.is_reserved or address.is_unspecified:
        return True
    if _in_any(address, ALLOWED_PRIVATE_ADDRESSES):
        return True
    if _in_any(address, ALLOWED_PUBLIC_ADDRESSES):
        return True
    # Fixtures are allowed where fixtures live and nowhere else, so the same
    # literal in an application module is still a finding.
    if path is not None and path.startswith("tests/"):
        return str(address) in FIXTURE_ADDRESSES
    return False


def unexplained_addresses(text: str, path: str | None = None) -> list[str]:
    """Addresses with no declared reason, given where they were found."""
    found = []
    for match in _ADDRESS.finditer(text):
        try:
            address = ipaddress.IPv4Address(match.group(1))
        except ValueError:
            continue
        if not _explained(address, path):
            found.append(str(address))
    return sorted(set(found))


def host_paths(text: str) -> list[str]:
    return sorted(set(_HOST_PATH.findall(text)) - set(ALLOWED_HOST_PATHS))


class DerivationEmpty(RuntimeError):
    """deploy/ is present but the gate could read no withheld value from it."""


def withheld_hits(text: str, literals) -> list[str]:
    """Occurrences of a withheld value, matched at its own boundaries.

    A bare substring search is wrong in both directions, and both were measured
    on this tree. The service account is a five-letter word, so searching for it
    as a substring finds it inside "available" in a dozen analyser modules. The
    administrative port is five digits, and defensestack/redaction.py already
    carries the same lesson for the same value: a longer digit run around it is
    a different number.
    """
    hits = []
    for literal in sorted(set(literals)):
        if literal.isdigit():
            pattern = r"(?<!\d)" + re.escape(literal) + r"(?!\d)"
        elif literal.isalpha():
            pattern = r"\b" + re.escape(literal) + r"\b"
        else:
            # An address or a path. Bounded on both sides so that a longer
            # address containing this one, in either direction, does not answer
            # for it. Described and not illustrated: a worked example here would
            # have to spell the value out, and this file is published.
            #
            # The trailing side accepts a full stop that ends a sentence and
            # rejects one that continues an address. The first form rejected
            # both, and the cost was measured rather than imagined: it hid a
            # withheld value written at the end of the comment that used to sit
            # here, in the one file exempt from the structural address check, so
            # the two checks had a hole exactly where they overlap. The rule
            # that catches this everywhere else is the rule whose own example
            # escaped it.
            pattern = r"(?<![\w.])" + re.escape(literal) + r"(?!\w)(?!\.\w)"
        if re.search(pattern, text):
            hits.append(literal)
    return hits


def derived_withheld_literals() -> list[str] | None:
    """The withheld values read back out of the area the release excludes.

    `deploy/` is not in the public surface and never will be: it is where the
    ingress address, the administrative port and the service account are
    functional rather than decorative. That makes it a source the gate can read
    without the values ever entering the release, and it arms the exact-literal
    pass everywhere a complete clone exists rather than only on one machine.

    Returns None where `deploy/` is absent, which is what a packaged release
    looks like. Raises where `deploy/` exists and yields nothing, because that
    is either a refactor that moved the values or a bug in this function, and
    both must be loud: a derivation that quietly returns an empty list disarms
    the check it feeds.
    """
    deploy = REPO_ROOT / "deploy"
    if not deploy.is_dir():
        return None

    found: set[str] = set()
    unit = deploy / "defensestack.service"
    if unit.exists():
        text = unit.read_text(encoding="utf-8", errors="ignore")
        found.update(re.findall(r"--port\s+(\d{2,5})", text))
    webhook = deploy / "webhook_server.py"
    if webhook.exists():
        text = webhook.read_text(encoding="utf-8", errors="ignore")
        found.update(re.findall(r'REPO_DIR\s*=\s*"(/home/[a-z][a-z0-9_-]*)', text))
        found.update(re.findall(r'env\["USER"\]\s*=\s*"([a-z][a-z0-9_-]*)"', text))
    for script in sorted(deploy.glob("*.sh")):
        text = script.read_text(encoding="utf-8", errors="ignore")
        for candidate in _ADDRESS.findall(text):
            try:
                address = ipaddress.IPv4Address(candidate)
            except ValueError:
                continue
            if not _explained(address):
                found.add(str(address))

    if not found:
        raise DerivationEmpty(
            "deploy/ exists but no withheld value could be read from it. Either "
            "the values moved, which is lot 3, or this function is broken. "
            "Update it or delete it, but do not let it return nothing."
        )
    # The account name also identifies its home directory and its log directory.
    for value in sorted(found):
        if value.startswith("/home/"):
            found.add(value.rsplit("/", 1)[-1])
    return sorted(found)


def local_withheld_literals() -> list[str] | None:
    """The exact values, read from the maintainer's untracked file.

    None when the file is absent, which is the normal state of a public clone:
    a clone has no laboratory to protect, and a tracked copy of the list would
    be the leak this module exists to prevent.
    """
    path = REPO_ROOT / "release" / "withheld.local.txt"
    if not path.exists():
        return None
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]
