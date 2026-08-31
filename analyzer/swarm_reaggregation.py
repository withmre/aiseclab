"""Re-aggregate a fragmented agent swarm before scoring it.

The state-of-the-art review lists this as an open problem. Modern commercial
offensive agents orchestrate thousands of short-lived agents in parallel: if one
agent issues two or three requests and dies, there is no inter-arrival
distribution to fit, no sequence entropy to compute and no run structure to
segment. Every session-level feature this project has, including the Part C
run-level ones, silently reads near-zero on a fragment. Nobody has convincingly
shown how to classify an aggregated multi-IP swarm as a single entity.

We are unusually well placed to try, because the machinery already exists for
another reason: `defensestack.identity_correlator.build_clusters` is a pure
union-find over shared signals, built to drive the `/identities` page. This
module points it at the swarm problem and, more importantly, **measures where it
stops working**.

The deliverable is not "re-aggregation works". It is a curve: given a session of
known features, fragmented across N shards, how much of the original feature
vector comes back? The honest result is a stated limit, which is a publishable
claim, rather than an unqualified capability.

Two guards are inherited and must not be relaxed for a research use:

  - Clustering never runs on JA4 alone. The weak tier requires a
    (ja4, user_agent, header_hash) triplet, and only when that triplet is rare.
  - The common-client stopword bound K caps how many IPs one weak triplet may
    merge, which is what stops a popular client from collapsing the internet
    into one identity.

And the false-merge direction is tested as hard as the recovery direction. Two
genuinely distinct operators behind one shared egress (the WARP case this
project already hit on 2026-08-02) must stay separate.

Pure functions, no database, no I/O.

See docs/rd_ia/05_Recherche_Scientifique/Plan_Action_PBQ1_Post_Recherche_2026-08-02.md
items 53 to 60.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Sequence

from defensestack.identity_correlator import build_clusters

from analyzer.run_segmentation import run_level_features

# Signal keys an event may carry. Everything else on the event is ignored here.
_STRONG_KEYS = {"cookie": "cookies", "device_fp": "device_fps"}
_WEAK_KEYS = {"ja4": "ja4s", "ua": "uas", "header_hash": "header_hashes"}

# Features compared when scoring a recovery. Chosen because they are the ones a
# fragment destroys: all of them need the whole session to mean anything.
RECOVERY_FEATURES = (
    "tool_run_count",
    "distinct_tools",
    "inter_run_gap_count",
    "adaptivity_bits",
    "has_inter_run_signal",
)


def fragment_events(
    events: Sequence[dict[str, Any]],
    n_shards: int,
    round_robin: bool = True,
    ip_prefix: str = "10.9",
) -> dict[str, list[dict[str, Any]]]:
    """Split one session across N synthetic source IPs, simulating a swarm.

    `round_robin=True` interleaves, which is the harder and more realistic case:
    a coordinator handing consecutive tasks to different workers. Contiguous
    sharding instead gives each worker a time slice, which preserves local
    structure and is easier to recover, so both are worth measuring.

    The signals ride along unchanged: whether the shards remain linkable is
    exactly what the caller is trying to find out, and stripping or forging
    signals here would answer the question by construction.
    """
    if n_shards < 1:
        raise ValueError("n_shards must be >= 1")
    ordered = sorted(events, key=lambda e: float(e.get("ts_ms") or 0))
    shards: dict[str, list[dict[str, Any]]] = defaultdict(list)
    total = len(ordered)
    for index, event in enumerate(ordered):
        if round_robin:
            shard = index % n_shards
        else:
            shard = min(n_shards - 1, (index * n_shards) // max(total, 1))
        shards[f"{ip_prefix}.{shard // 256}.{shard % 256}"].append(event)
    return dict(shards)


def observations_from_events(
    events_by_ip: dict[str, Sequence[dict[str, Any]]]
) -> dict[str, dict[str, Any]]:
    """Build the compact observation map `build_clusters` consumes.

    One entry per IP, each a set per signal kind. Absent signals stay absent
    rather than becoming an empty-string member, because an empty value shared
    by every fragment would merge the whole swarm for the wrong reason and would
    look like a success.
    """
    observations: dict[str, dict[str, Any]] = {}
    for ip, events in events_by_ip.items():
        entry: dict[str, set[str]] = {
            target: set() for target in list(_STRONG_KEYS.values()) + list(_WEAK_KEYS.values())
        }
        for event in events:
            for source, target in {**_STRONG_KEYS, **_WEAK_KEYS}.items():
                value = event.get(source)
                if value:
                    entry[target].add(str(value))
        observations[ip] = entry
    return observations


def reaggregate(
    events_by_ip: dict[str, Sequence[dict[str, Any]]],
    common_client_max_ips: int | None = None,
    weak_links: bool = True,
) -> list[dict[str, Any]]:
    """Group fragments back into candidate identities.

    Delegates to the production correlator so a research result cannot drift
    away from what the live `/identities` page does. `common_client_max_ips`
    left as None keeps the production K.
    """
    observations = observations_from_events(events_by_ip)
    kwargs: dict[str, Any] = {"weak_links": weak_links}
    if common_client_max_ips is not None:
        kwargs["common_client_max_ips"] = common_client_max_ips
    return build_clusters(observations, **kwargs)


def _events_of(cluster: dict[str, Any],
               events_by_ip: dict[str, Sequence[dict[str, Any]]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ip in cluster.get("member_ips", []):
        out.extend(events_by_ip.get(ip, []))
    return out


def recovery_report(
    events: Sequence[dict[str, Any]],
    n_shards: int,
    round_robin: bool = True,
    common_client_max_ips: int | None = None,
) -> dict[str, Any]:
    """Fragment a known session, re-aggregate it, and measure what came back.

    `recovered_event_fraction` is the honest headline: the share of the original
    events that landed in the single largest recovered cluster. A value of 1.0
    with `cluster_count` 1 means the swarm was fully reassembled; anything less
    means the feature vector is being computed on a fragment.

    `feature_delta` reports, per Part C feature, the value on the original
    session against the value on the largest recovered cluster. This is what
    turns "we linked some IPs" into "the fingerprint survived", which are not
    the same claim.
    """
    baseline = run_level_features(events)
    shards = fragment_events(events, n_shards, round_robin=round_robin)
    clusters = reaggregate(shards, common_client_max_ips=common_client_max_ips)

    if not clusters:
        return {
            "n_shards": n_shards,
            "cluster_count": 0,
            "recovered_event_fraction": 0.0,
            "baseline": baseline,
            "recovered": None,
            "feature_delta": {},
        }

    largest = max(clusters, key=lambda c: len(_events_of(c, shards)))
    recovered_events = _events_of(largest, shards)
    recovered = run_level_features(recovered_events)

    delta = {
        key: {"baseline": baseline.get(key), "recovered": recovered.get(key)}
        for key in RECOVERY_FEATURES
    }

    return {
        "n_shards": n_shards,
        "round_robin": round_robin,
        "cluster_count": len(clusters),
        "largest_cluster_ips": len(largest.get("member_ips", [])),
        "reasons": sorted(largest.get("reasons", set())),
        "recovered_event_fraction": round(
            len(recovered_events) / len(events), 4) if events else 0.0,
        "fully_recovered": len(clusters) == 1 and len(recovered_events) == len(events),
        "baseline": baseline,
        "recovered": recovered,
        "feature_delta": delta,
    }


def recovery_curve(
    events: Sequence[dict[str, Any]],
    shard_counts: Sequence[int] = (2, 4, 8, 16, 32, 64),
    round_robin: bool = True,
) -> list[dict[str, Any]]:
    """The deliverable: recovery as a function of fragmentation.

    Reported as a curve rather than a single number because the claim worth
    publishing is a limit ("the fingerprint survives up to N shards"), not a
    capability.
    """
    rows = []
    for n_shards in shard_counts:
        report = recovery_report(events, n_shards, round_robin=round_robin)
        rows.append({
            "n_shards": n_shards,
            "cluster_count": report["cluster_count"],
            "recovered_event_fraction": report["recovered_event_fraction"],
            "fully_recovered": report["fully_recovered"],
            "tool_run_count": report["recovered"]["tool_run_count"] if report["recovered"] else None,
            "baseline_tool_run_count": report["baseline"]["tool_run_count"],
        })
    return rows
