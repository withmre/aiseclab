#!/usr/bin/env python3
"""Whitelist Internet-wide research scanners in the response pipeline.

Why this exists
---------------
Once the honeypot answers on port 80 it is crawled continuously, and crawlers
hit exactly the paths that raise the behavioural score: /.env, /wp-login.php,
/phpmyadmin, /cgi-bin. A crawler that drifts past the BLOCK threshold is
ipset-DROPped in both INPUT and DOCKER-USER, which also removes its access to
the honeypot. From then on every re-scan sees a filtered host, so a honeypot
classification can never be revised, and we lose the discovery channel that
exposing port 80 was meant to open.

Whitelisting here caps the *response* at OBSERVE. Detection, logging, CTI
enrichment and the SOC pipeline are upstream and keep running, so the scanner
traffic is still collected as intelligence. This matches
docs/rd_ia/09_SOC_Playbooks/SOP_Scanners_Legitimes.md, which already classes
these operators as false positives but had no enforcement path.

Sources
-------
Censys publishes its scanner ranges for opt-out. The remaining entries are the
documented core ranges of the other operators plus the /24s actually observed
in our own detection_logs. Treat this as an operator-maintained list: verify
before adding, and drop anything that stops being a research scanner.

Usage
-----
    PYTHONPATH=. python scripts/whitelist_research_scanners.py --dry-run
    PYTHONPATH=. python scripts/whitelist_research_scanners.py
    PYTHONPATH=. python scripts/whitelist_research_scanners.py --list
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.response_pipeline import (  # noqa: E402
    _cidr_whitelist_cache,
    add_whitelist,
    is_whitelisted,
)

# (CIDR, operator), kept as CIDR because every one of these rotates across the
# range; an exact-IP entry would be stale within days.
RESEARCH_SCANNER_RANGES: list[tuple[str, str]] = [
    # Censys, published for opt-out.
    ("162.142.125.0/24", "censys"),
    ("167.94.138.0/24", "censys"),
    ("167.94.145.0/24", "censys"),
    ("167.94.146.0/24", "censys"),
    ("167.248.133.0/24", "censys"),
    ("199.45.154.0/24", "censys"),
    ("199.45.155.0/24", "censys"),
    # Shodan core crawler ranges.
    ("66.240.192.0/18", "shodan"),
    ("71.6.128.0/17", "shodan"),
    ("80.82.77.0/24", "shodan"),
    ("82.221.105.0/24", "shodan"),
    ("89.248.165.0/24", "shodan"),
    ("89.248.167.0/24", "shodan"),
    ("198.20.69.0/24", "shodan"),
    # Palo Alto Cortex Xpanse. Observed in our own logs as 66.132.172/186/195.x.
    ("66.132.128.0/17", "palo-alto-xpanse"),
    # Internet-measurement sweeps observed in detection_logs on 2026-07-27/28.
    ("198.235.24.0/24", "internet-census"),
    ("205.210.31.0/24", "internet-census"),
    ("147.185.132.0/24", "internet-census"),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="show what would change")
    parser.add_argument("--list", action="store_true", help="show current match status only")
    args = parser.parse_args()

    if args.list:
        for cidr, operator in RESEARCH_SCANNER_RANGES:
            probe = cidr.split("/")[0].rsplit(".", 1)[0] + ".1"
            ok, reason = is_whitelisted(probe)
            print(f"  {'OK ' if ok else '-- '} {cidr:<20} {operator:<18} {reason or ''}")
        return 0

    added = 0
    for cidr, operator in RESEARCH_SCANNER_RANGES:
        reason = f"research scanner ({operator})"
        if args.dry_run:
            print(f"  would add {cidr:<20} {reason}")
            continue
        add_whitelist(cidr, reason, added_by="whitelist_research_scanners")
        added += 1
        print(f"  added {cidr:<20} {reason}")

    if not args.dry_run:
        # The lookup path caches CIDR rows for 5 minutes; drop it so the new
        # entries take effect immediately instead of at the next expiry.
        _cidr_whitelist_cache["_ts"] = 0.0
        print(f"\n{added} range(s) whitelisted. Response capped at OBSERVE; "
              "detection and CTI collection are unaffected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
