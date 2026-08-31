"""Unit tests for the global identity correlator.

The clustering functions are pure (no I/O) so the union-find, the weak-triplet
"common client" guard, the confidence ladder and the deterministic cluster id
are tested directly. A final DB-backed test exercises the ingest-observation
upsert, the full re-cluster and the read APIs against the isolated pytest DB.
"""

from defensestack import identity_correlator as ic


def _obs(**kw):
    base = {"device_fps": set(), "cookies": set(), "ja4s": set(),
            "uas": set(), "header_hashes": set()}
    base.update(kw)
    return base


def test_strong_device_fp_merges_across_ips():
    obs = {
        "1.1.1.1": _obs(device_fps={"fpA"}),
        "2.2.2.2": _obs(device_fps={"fpA"}),
        "3.3.3.3": _obs(device_fps={"fpB"}),
    }
    clusters = ic.build_clusters(obs)
    sets = [sorted(c["member_ips"]) for c in clusters]
    assert ["1.1.1.1", "2.2.2.2"] in sets
    assert ["3.3.3.3"] in sets
    merged = next(c for c in clusters if len(c["member_ips"]) == 2)
    assert "device_fp" in merged["reasons"]


def test_cookie_merges_across_ips():
    obs = {"a": _obs(cookies={"ck.sig"}), "b": _obs(cookies={"ck.sig"})}
    clusters = ic.build_clusters(obs)
    assert len(clusters) == 1
    assert clusters[0]["reasons"] == {"cookie"}


def test_transitive_merge_bridges_two_signals():
    # a~b by device fp, b~c by cookie -> the three collapse into one identity.
    obs = {
        "a": _obs(device_fps={"fp"}),
        "b": _obs(device_fps={"fp"}, cookies={"ck"}),
        "c": _obs(cookies={"ck"}),
    }
    clusters = ic.build_clusters(obs)
    assert len(clusters) == 1
    assert sorted(clusters[0]["member_ips"]) == ["a", "b", "c"]
    assert {"device_fp", "cookie"} <= clusters[0]["reasons"]


def test_weak_triplet_merges_when_rare():
    obs = {
        "x": _obs(ja4s={"j"}, uas={"UA"}, header_hashes={"h"}),
        "y": _obs(ja4s={"j"}, uas={"UA"}, header_hashes={"h"}),
    }
    clusters = ic.build_clusters(obs)
    assert len(clusters) == 1
    assert clusters[0]["reasons"] == {"weak_triplet"}


def test_common_client_triplet_never_merges():
    # The same (ja4|ua|header) triplet on many IPs is a non-identifying
    # stopword and must not collapse unrelated actors.
    obs = {
        f"10.0.0.{i}": _obs(ja4s={"common"}, uas={"UA"}, header_hashes={"h"})
        for i in range(ic._COMMON_CLIENT_MAX_IPS + 5)
    }
    clusters = ic.build_clusters(obs)
    assert all(len(c["member_ips"]) == 1 for c in clusters)


def test_weak_links_can_be_disabled():
    obs = {
        "x": _obs(ja4s={"j"}, uas={"UA"}, header_hashes={"h"}),
        "y": _obs(ja4s={"j"}, uas={"UA"}, header_hashes={"h"}),
    }
    clusters = ic.build_clusters(obs, weak_links=False)
    assert all(len(c["member_ips"]) == 1 for c in clusters)


def test_ja4_alone_never_merges():
    # A shared JA4 without a shared UA and header is not a link on its own.
    obs = {
        "x": _obs(ja4s={"j"}, uas={"UA1"}, header_hashes={"h1"}),
        "y": _obs(ja4s={"j"}, uas={"UA2"}, header_hashes={"h2"}),
    }
    clusters = ic.build_clusters(obs)
    assert all(len(c["member_ips"]) == 1 for c in clusters)


def test_cluster_id_is_deterministic_and_order_independent():
    assert ic._cluster_id(["1.1.1.1", "2.2.2.2"]) == ic._cluster_id(["2.2.2.2", "1.1.1.1"])
    assert ic._cluster_id(["a"]) != ic._cluster_id(["b"])


def test_confidence_ladder():
    assert ic._confidence(2, {"device_fp"}, True) == "high"
    assert ic._confidence(2, {"cookie"}, True) == "high"
    assert ic._confidence(2, {"weak_triplet"}, False) == "medium"
    assert ic._confidence(1, set(), True) == "medium"
    assert ic._confidence(1, set(), False) == "low"


def test_json_set_roundtrip():
    s = {"b", "a", "c"}
    assert ic._load_json_set(ic._dump_set(s)) == s
    assert ic._load_json_set(None) == set()
    assert ic._load_json_set("not json") == set()


def _clear_identity_tables():
    conn = ic._get_connection()
    try:
        for table in ("identity_cluster_members", "identity_clusters",
                      "identity_observations", "identity_build_state"):
            conn.execute(f"DELETE FROM {table}")
        conn.commit()
    finally:
        conn.close()


def _seed(**kw):
    row = {
        "device_fps": set(), "cookies": set(), "ja4s": set(), "uas": set(),
        "header_hashes": set(), "sec_ch_platforms": set(),
        "first_seen": None, "last_seen": None, "request_count": 0,
        "telemetry_count": 0, "interaction_count": 0, "max_ai_score": 0,
        "sample_ua": "", "sample_renderer": "",
    }
    row.update(kw)
    return row


def test_db_roundtrip_recluster_and_read():
    from defensestack import database
    database.init_db()
    _clear_identity_tables()
    acc = {
        "5.5.5.5": _seed(device_fps={"d1"}, ja4s={"t"}, uas={"curl/8"},
                         header_hashes={"h"}, first_seen="2026-07-27T10:00:00+00:00",
                         last_seen="2026-07-27T10:05:00+00:00", request_count=4,
                         telemetry_count=1, max_ai_score=82, sample_ua="curl/8",
                         sample_renderer="ANGLE (NVIDIA)"),
        "6.6.6.6": _seed(device_fps={"d1"}, ja4s={"t"}, uas={"curl/8"},
                         header_hashes={"h"}, first_seen="2026-07-28T09:00:00+00:00",
                         last_seen="2026-07-28T09:10:00+00:00", request_count=3,
                         telemetry_count=1, max_ai_score=77, sample_ua="curl/8"),
    }
    ic._upsert_observations(acc)
    persisted = ic._recluster()
    assert persisted >= 1

    summary = ic.get_identity_summary()
    assert summary["multi_ip_identities"] >= 1
    assert summary["tracked_ips"] >= 2

    ids = ic.list_identities(min_ips=2)
    match = [c for c in ids if sorted(c["member_ips"]) == ["5.5.5.5", "6.6.6.6"]]
    assert match, "the two IPs sharing a device fp should form one identity"
    cluster = match[0]
    assert cluster["confidence"] == "high"
    assert cluster["ai_score"] >= 82
    assert "device_fp" in cluster["link_reasons"]

    detail = ic.get_identity(cluster["cluster_id"])
    assert detail is not None
    assert len(detail["members"]) == 2
    assert detail["sample_renderer"] == "ANGLE (NVIDIA)"

    # Reverse lookup: a member IP resolves to its cluster (CTI sheet uses this).
    by_ip = ic.get_identity_for_ip("6.6.6.6")
    assert by_ip is not None
    assert by_ip["cluster_id"] == cluster["cluster_id"]
    assert sorted(m["src_ip"] for m in by_ip["members"]) == ["5.5.5.5", "6.6.6.6"]
    assert ic.get_identity_for_ip("9.9.9.9") is None

    # Re-clustering is idempotent (full replace, deterministic id).
    assert ic._recluster() == persisted
    _clear_identity_tables()


def test_get_identity_unknown_returns_none():
    from defensestack import database
    database.init_db()
    assert ic.get_identity("id_does_not_exist") is None
    assert ic.get_identity_for_ip("203.0.113.200") is None
    assert ic.get_identity_for_ip("") is None
