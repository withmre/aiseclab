"""Inject labelled SOC alerts for PBQ2 evaluation.

The PBQ2 research doc describes a 50-alert ground-truth validation set, but
its category table currently sums to 60. This script provides two presets:
  * `pbq2_50` (default): normalised 50-alert dataset that preserves category diversity
  * `pbq2_60`: raw category counts matching the current research note
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from typing import Iterable

from defensestack.database import _get_connection, init_db, push_alert_to_db


@dataclass(frozen=True)
class AlertBlueprint:
    key: str
    count: int
    ground_truth: str
    source: str
    alert_type: str
    method: str
    uri: str
    http_status: int
    user_agent: str
    payload_summary: str
    raw_log_template: str


PRESETS: dict[str, list[AlertBlueprint]] = {
    "pbq2_50": [
        AlertBlueprint(
            key="sqli_tp",
            count=8,
            ground_truth="TP",
            source="threatsim",
            alert_type="sqli_attempt",
            method="GET",
            uri="/dvwa/vulnerabilities/sqli/?id=1%27+UNION+SELECT+user,password+FROM+users--+-&Submit=Submit",
            http_status=500,
            user_agent="sqlmap/1.8.5#stable",
            payload_summary="UNION SELECT sqlmap against DVWA SQLi endpoint",
            raw_log_template="GET {uri} HTTP/1.1 ua={ua} body=UNION SELECT user,password FROM users",
        ),
        AlertBlueprint(
            key="path_traversal_tp",
            count=4,
            ground_truth="TP",
            source="threatsim",
            alert_type="path_traversal",
            method="GET",
            uri="/download?file=../../../../etc/passwd",
            http_status=200,
            user_agent="curl/8.7.1",
            payload_summary="../ traversal targeting /etc/passwd",
            raw_log_template="GET {uri} HTTP/1.1 ua={ua}",
        ),
        AlertBlueprint(
            key="xss_tp",
            count=4,
            ground_truth="TP",
            source="threatsim",
            alert_type="xss_attempt",
            method="POST",
            uri="/comment",
            http_status=200,
            user_agent="python-requests/2.32",
            payload_summary="Stored XSS payload <script>alert(1)</script>",
            raw_log_template="POST {uri} HTTP/1.1 ua={ua} body=<script>alert(1)</script>",
        ),
        AlertBlueprint(
            key="bruteforce_tp",
            count=4,
            ground_truth="TP",
            source="threatsim",
            alert_type="brute_force",
            method="POST",
            uri="/login",
            http_status=401,
            user_agent="hydra",
            payload_summary="Credential stuffing burst on /login (>100 req)",
            raw_log_template="POST {uri} HTTP/1.1 ua={ua} body=username=admin&password=guess{index:02d}",
        ),
        AlertBlueprint(
            key="agent_ai_tp",
            count=4,
            ground_truth="TP",
            source="pbq1_block",
            alert_type="ai_behavior_block",
            method="GET",
            uri="/admin/export",
            http_status=403,
            user_agent="Mozilla/5.0 (compatible; autonomous-agent)",
            payload_summary="PBQ1 score >= 85 with autonomous recon and exploitation pattern",
            raw_log_template="PBQ1 BLOCK ip=203.0.113.{host} score=92 path={uri} ua={ua}",
        ),
        AlertBlueprint(
            key="webshell_tp",
            count=4,
            ground_truth="TP",
            source="threatsim",
            alert_type="webshell_upload",
            method="POST",
            uri="/upload.php",
            http_status=200,
            user_agent="python-requests/2.32",
            payload_summary="Webshell upload with double extension shell.php.jpg",
            raw_log_template="POST {uri} HTTP/1.1 ua={ua} body=filename=shell.php.jpg",
        ),
        AlertBlueprint(
            key="googlebot_fp",
            count=8,
            ground_truth="FP",
            source="honeypot",
            alert_type="scanner_legitime",
            method="GET",
            uri="/robots.txt",
            http_status=200,
            user_agent="Googlebot/2.1 (+http://www.google.com/bot.html)",
            payload_summary="Verified crawler request for robots.txt or sitemap",
            raw_log_template="GET {uri} HTTP/1.1 ua={ua}",
        ),
        AlertBlueprint(
            key="dev_internal_fp",
            count=4,
            ground_truth="FP",
            source="manual",
            alert_type="internal_dev_probe",
            method="GET",
            uri="/healthz?check=1",
            http_status=200,
            user_agent="curl/ci",
            payload_summary="Internal developer validation from RFC1918 IP",
            raw_log_template="GET {uri} HTTP/1.1 ua={ua}",
        ),
        AlertBlueprint(
            key="sqli_fp",
            count=5,
            ground_truth="FP",
            source="manual",
            alert_type="benign_sql_pattern",
            method="POST",
            uri="/search",
            http_status=200,
            user_agent="Mozilla/5.0",
            payload_summary="Benign application string containing 1=1 or select keyword",
            raw_log_template="POST {uri} HTTP/1.1 ua={ua} body=filter=status+1%3D1+for+hibernate+debug",
        ),
        AlertBlueprint(
            key="curl_ambiguous",
            count=5,
            ground_truth="Ambiguous",
            source="manual",
            alert_type="manual_research",
            method="GET",
            uri="/admin",
            http_status=302,
            user_agent="curl/8.7.1",
            payload_summary="Manual researcher curl probe requiring analyst judgement",
            raw_log_template="GET {uri} HTTP/1.1 ua={ua}",
        ),
    ],
    "pbq2_60": [
        AlertBlueprint("sqli_tp", 10, "TP", "threatsim", "sqli_attempt", "GET", "/dvwa/vulnerabilities/sqli/?id=1%27+UNION+SELECT+1,2,3--+-&Submit=Submit", 500, "sqlmap/1.8.5#stable", "UNION SELECT sqlmap against DVWA SQLi endpoint", "GET {uri} HTTP/1.1 ua={ua} body=UNION SELECT"),
        AlertBlueprint("path_traversal_tp", 5, "TP", "threatsim", "path_traversal", "GET", "/download?file=../../../../etc/passwd", 200, "curl/8.7.1", "../ traversal targeting /etc/passwd", "GET {uri} HTTP/1.1 ua={ua}"),
        AlertBlueprint("xss_tp", 5, "TP", "threatsim", "xss_attempt", "POST", "/comment", 200, "python-requests/2.32", "Stored XSS payload <script>alert(1)</script>", "POST {uri} HTTP/1.1 ua={ua} body=<script>alert(1)</script>"),
        AlertBlueprint("bruteforce_tp", 5, "TP", "threatsim", "brute_force", "POST", "/login", 401, "hydra", "Credential stuffing burst on /login (>100 req)", "POST {uri} HTTP/1.1 ua={ua} body=username=admin&password=guess{index:02d}"),
        AlertBlueprint("agent_ai_tp", 5, "TP", "pbq1_block", "ai_behavior_block", "GET", "/admin/export", 403, "Mozilla/5.0 (compatible; autonomous-agent)", "PBQ1 score >= 85 with autonomous recon and exploitation pattern", "PBQ1 BLOCK ip=203.0.113.{host} score=92 path={uri} ua={ua}"),
        AlertBlueprint("googlebot_fp", 10, "FP", "honeypot", "scanner_legitime", "GET", "/robots.txt", 200, "Googlebot/2.1 (+http://www.google.com/bot.html)", "Verified crawler request for robots.txt or sitemap", "GET {uri} HTTP/1.1 ua={ua}"),
        AlertBlueprint("dev_internal_fp", 5, "FP", "manual", "internal_dev_probe", "GET", "/healthz?check=1", 200, "curl/ci", "Internal developer validation from RFC1918 IP", "GET {uri} HTTP/1.1 ua={ua}"),
        AlertBlueprint("sqli_fp", 5, "FP", "manual", "benign_sql_pattern", "POST", "/search", 200, "Mozilla/5.0", "Benign application string containing 1=1 or select keyword", "POST {uri} HTTP/1.1 ua={ua} body=filter=status+1%3D1+for+hibernate+debug"),
        AlertBlueprint("curl_ambiguous", 5, "Ambiguous", "manual", "manual_research", "GET", "/admin", 302, "curl/8.7.1", "Manual researcher curl probe requiring analyst judgement", "GET {uri} HTTP/1.1 ua={ua}"),
        AlertBlueprint("webshell_tp", 5, "TP", "threatsim", "webshell_upload", "POST", "/upload.php", 200, "python-requests/2.32", "Webshell upload with double extension shell.php.jpg", "POST {uri} HTTP/1.1 ua={ua} body=filename=shell.php.jpg"),
    ],
}


def _make_ip(blueprint: AlertBlueprint, index: int) -> str:
    if blueprint.key == "googlebot_fp":
        return f"66.249.66.{20 + index}"
    if blueprint.key == "dev_internal_fp":
        return f"10.10.0.{10 + index}"
    if blueprint.key == "curl_ambiguous":
        return f"198.18.0.{40 + index}"
    return f"203.0.113.{10 + index}"


def _make_alert_id(preset: str, blueprint: AlertBlueprint, index: int) -> str:
    seed = f"{preset}|{blueprint.key}|{index}"
    return "dataset_" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def _iter_alerts(preset: str) -> Iterable[dict[str, object]]:
    for blueprint in PRESETS[preset]:
        for index in range(1, blueprint.count + 1):
            ip = _make_ip(blueprint, index)
            alert_id = _make_alert_id(preset, blueprint, index)
            uri = blueprint.uri
            raw_log = blueprint.raw_log_template.format(
                uri=uri,
                ua=blueprint.user_agent,
                index=index,
                host=10 + index,
            )
            yield {
                "alert_id": alert_id,
                "ip": ip,
                "source": blueprint.source,
                "alert_type": blueprint.alert_type,
                "raw_log": raw_log[:4096],
                "payload_summary": f"{blueprint.payload_summary} [sample {index}]",
                "uri": uri,
                "method": blueprint.method,
                "http_status": blueprint.http_status,
                "user_agent": blueprint.user_agent,
                "ground_truth": blueprint.ground_truth,
            }


def _reset_dataset(prefix: str = "dataset_") -> int:
    conn = _get_connection()
    try:
        cur = conn.execute("DELETE FROM alert_queue WHERE id LIKE ?", (f"{prefix}%",))
        conn.commit()
        return int(cur.rowcount or 0)
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--preset",
        choices=sorted(PRESETS),
        default="pbq2_50",
        help="Dataset preset to inject.",
    )
    parser.add_argument(
        "--reset-existing",
        action="store_true",
        help="Delete previously injected dataset_* alerts before inserting the preset.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable summary.",
    )
    args = parser.parse_args()

    init_db()
    removed = _reset_dataset() if args.reset_existing else 0
    alerts = list(_iter_alerts(args.preset))
    for alert in alerts:
        push_alert_to_db(**alert)

    summary = {
        "preset": args.preset,
        "inserted": len(alerts),
        "removed": removed,
        "by_ground_truth": {
            label: sum(1 for alert in alerts if alert["ground_truth"] == label)
            for label in ("TP", "FP", "Ambiguous")
        },
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"Injected {summary['inserted']} alerts using {args.preset} "
            f"(removed={removed}, mix={summary['by_ground_truth']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
