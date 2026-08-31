"""The governance record must state the retention the code actually applies.

A retention policy is worth what its enforcement is worth, and this project has
just learned that the hard way: the raw honeypot request log was governed by a
documented seven-day rule that no process had ever executed, and 81 days of
third-party records accumulated behind it.

The class of defect this file guards is narrower and more insidious: the number
in the document drifting away from the number in the code, so that the record
describes a retention nobody applies. Only the code deletes anything, so the
code is the authority and the document is compared against it.
"""
from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_DOC = _ROOT / "LEGAL_AND_DATA_GOVERNANCE.md"


def _archive_constants() -> tuple[int, int]:
    """The two retention periods as scripts/archive_honeypot_logs.py sets them.

    Read out of the source rather than imported: importing pulls the module's
    path resolution, which probes the host log directory and behaves differently
    on a developer machine than on the recording host.
    """
    source = (_ROOT / "scripts" / "archive_honeypot_logs.py").read_text(encoding="utf-8")
    raw = re.search(r"^RETENTION_DAYS\s*=\s*(\d+)", source, re.M)
    archive = re.search(r'AISEC_HONEYPOT_ARCHIVE_DAYS",\s*"(\d+)"', source)
    assert raw, "scripts/archive_honeypot_logs.py no longer sets RETENTION_DAYS"
    assert archive, "the archive retention default is no longer a literal"
    return int(raw.group(1)), int(archive.group(1))


def test_the_governance_record_states_the_retention_the_code_applies():
    if not _DOC.exists():
        return
    raw_days, archive_days = _archive_constants()
    text = _DOC.read_text(encoding="utf-8")
    assert f"**{raw_days} days**" in text, (
        f"the code keeps the raw log for {raw_days} days and "
        "LEGAL_AND_DATA_GOVERNANCE.md does not say so"
    )
    years = archive_days // 365
    stated = "**1 year**" if years == 1 else f"**{years} years**"
    assert stated in text, (
        f"the code keeps the compressed archive for {archive_days} days "
        f"({stated}) and LEGAL_AND_DATA_GOVERNANCE.md does not say so"
    )


def test_the_governance_record_does_not_claim_encryption_it_does_not_have():
    """The one error a document like this must never contain.

    The database and the disk are unencrypted, and the transport to the
    administrative interface is plain HTTP inside a VPN tunnel. A record that
    claimed otherwise would misdescribe the protection of personal data, which
    is worse than having no record.
    """
    if not _DOC.exists():
        return
    text = _DOC.read_text(encoding="utf-8")
    for phrase in ("**not encrypted**", "unencrypted HTTP"):
        assert phrase in text, (
            f"LEGAL_AND_DATA_GOVERNANCE.md no longer states {phrase!r}; if the "
            "host gained encryption, change the table and this guard together, "
            "and only after verifying it on the host"
        )


def test_the_governance_record_names_the_off_host_transfer():
    """A full copy of the database used to leave the machine four times a day,
    to a Discord webhook. It was removed on 2026-08-29.

    The removal has to stay visible, not silently vanish: a governance record
    that stopped naming the transfer at all would erase the decision. So the
    record must still describe the six-hourly backup, still name the Discord
    upload it once had, and now state that the upload was removed.
    """
    if not _DOC.exists():
        return
    text = _DOC.read_text(encoding="utf-8").lower()
    assert "discord" in text and "six hours" in text, (
        "LEGAL_AND_DATA_GOVERNANCE.md no longer describes the six-hourly "
        "backup or its former off-host upload; keep section 5 rather than "
        "deleting it."
    )
    assert "removed" in text, (
        "section 5 must state that the off-host Discord upload was removed, "
        "not just drop the description of it"
    )
