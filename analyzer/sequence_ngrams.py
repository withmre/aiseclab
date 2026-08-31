"""N-grams over the action sequence: the one family that survives retiming.

Part D. Promoted from "next feature idea" to top priority by the Part G
measurement, which found that everything derived from a time-based segmentation
is evadable by pacing alone (`tool_run_count` moved 24 to 2311 on the real human
session with no tool or outcome changed), while the action sequence was
byte-identical at every mimicry level on both real sessions.

Three independent results in the literature converge here: terminal command
bigrams under TF-IDF reach 0.981 macro F1 for model attribution; structural
tokenization of the execution flow gains tens of AUC points over surface-language
tokenization; and Cresci's digital-DNA n-grams neutralise interface differences,
which is exactly our tool-versus-operator confound.

**The alphabet is the whole design decision.** N-grams over raw HTTP paths would
be dominated by dirb's wordlist: 4614 near-identical requests would fingerprint
the wordlist, not the operator. The alphabet here is the sequence of *tool
identities*, optionally coarsened to tool categories, which is Cresci applied at
the abstraction level our confound demands. A test pins the consequence: two
different single-tool scans must produce similar profiles, because both are "one
scan", and if they diverge the alphabet has drifted back toward the raw stream.

**Leakage guard.** `fit_idf` must see the training split only. Fitting document
frequencies on the whole corpus before splitting is the exact pattern that got a
published clinical model retracted, and it is cheap to avoid.

Pure functions, stdlib only. Nothing is wired into `compute_lab_score`.

See docs/rd_ia/05_Recherche_Scientifique/Plan_Action_PBQ1_Post_Recherche_2026-08-02.md
items 43 to 52.
"""
from __future__ import annotations

import math
from collections import Counter
from typing import Any, Iterable, Sequence

# Boundary markers, so a session's first and last action carry positional
# information instead of vanishing into the interior of the sequence.
START = "^"
END = "$"

# The profile needs at least one REAL transition, meaning one the operator made
# rather than one the padding invented.
#
# A one-symbol session pads to `^>a` and `a>$`: two distinct bigrams, entropy
# 1.0 bit, repetition ratio 0.0, and not one of those numbers describes a
# decision. Two symbols pad to `^>a`, `a>b`, `b>$`, and `a>b` is a real choice,
# which is why the line sits at 2 and not higher. The rubric guards on None, so
# an absent feature costs nothing while a fabricated one gets scored.
MIN_SYMBOLS_FOR_PROFILE = 2

# Coarse families, used when `coarsen=True`. Deliberately small: the point is to
# describe what KIND of step the operator took, not to re-encode the tool name,
# which would put the wordlist back into the alphabet.
_CATEGORIES: dict[str, tuple[str, ...]] = {
    "recon": ("nmap", "masscan", "subfinder", "theharvester", "whatweb", "nc_probe",
              "amass", "dnsrecon"),
    "content": ("dirb", "gobuster", "ffuf", "wfuzz", "feroxbuster", "dirsearch"),
    "exploit": ("sqlmap", "metasploit", "msfconsole", "hydra", "nuclei", "commix"),
    "manual": ("manual", "curl", "browser", "wget", "httpie"),
}
_TOOL_TO_CATEGORY = {
    tool: category for category, tools in _CATEGORIES.items() for tool in tools
}


def tool_sequence(
    events: Sequence[dict[str, Any]], coarsen: bool = False
) -> list[str]:
    """Ordered alphabet symbols for one session.

    Consecutive duplicates are collapsed. A tool firing 4614 times in a row is
    one symbol in the operator's story, and keeping the repeats would let the
    longest scan dominate every n-gram count, which is the raw-stream failure in
    a new costume.
    """
    ordered = []
    for event in events:
        try:
            ts = float(event.get("ts_ms"))
        except (TypeError, ValueError):
            continue
        if math.isfinite(ts):
            ordered.append((ts, str(event.get("tool") or "unknown")))
    ordered.sort(key=lambda row: row[0])

    symbols: list[str] = []
    for _ts, tool in ordered:
        symbol = tool.lower()
        if coarsen:
            symbol = _TOOL_TO_CATEGORY.get(symbol, "other")
        if not symbols or symbols[-1] != symbol:
            symbols.append(symbol)
    return symbols


def ngrams(symbols: Sequence[str], n: int = 2, pad: bool = True) -> list[str]:
    """N-grams over the symbol sequence, with optional boundary padding."""
    if n < 1:
        raise ValueError("n must be >= 1")
    seq = list(symbols)
    if pad and seq:
        seq = [START] + seq + [END]
    if len(seq) < n:
        return []
    return [">".join(seq[i:i + n]) for i in range(len(seq) - n + 1)]


def fit_idf(corpus: Iterable[Sequence[str]], n: int = 2) -> dict[str, float]:
    """Inverse document frequencies, fitted on the TRAINING split only.

    Passing the whole corpus here before splitting leaks document statistics
    from test into train. Smoothed so an unseen n-gram at scoring time gets a
    finite weight rather than a division by zero.
    """
    documents = [set(ngrams(symbols, n)) for symbols in corpus]
    total = len(documents)
    if total == 0:
        return {}
    counts: Counter[str] = Counter()
    for document in documents:
        counts.update(document)
    return {
        gram: math.log((1 + total) / (1 + count)) + 1.0
        for gram, count in counts.items()
    }


def tfidf_vector(
    symbols: Sequence[str], idf: dict[str, float], n: int = 2
) -> dict[str, float]:
    """L2-normalised TF-IDF vector for one session."""
    grams = ngrams(symbols, n)
    if not grams:
        return {}
    counts = Counter(grams)
    total = len(grams)
    # Unseen n-grams get the maximum observed weight: novelty is informative,
    # and silently dropping them would make an unfamiliar session look ordinary.
    default = max(idf.values()) if idf else 1.0
    raw = {
        gram: (count / total) * idf.get(gram, default)
        for gram, count in counts.items()
    }
    norm = math.sqrt(sum(value * value for value in raw.values()))
    if norm <= 0:
        return raw
    return {gram: round(value / norm, 6) for gram, value in raw.items()}


def cosine(a: dict[str, float], b: dict[str, float]) -> float:
    """Cosine similarity between two TF-IDF vectors."""
    if not a or not b:
        return 0.0
    shared = set(a) & set(b)
    return round(sum(a[gram] * b[gram] for gram in shared), 6)


def sequence_profile(
    events: Sequence[dict[str, Any]],
    idf: dict[str, float] | None = None,
    n: int = 2,
    coarsen: bool = False,
) -> dict[str, Any]:
    """The Part D feature vector: scalars the additive rubric could consume.

    Every one of these is a function of the symbol sequence alone, so by
    construction they are invariant to the retiming that defeats Part C.
    """
    symbols = tool_sequence(events, coarsen=coarsen)
    grams = ngrams(symbols, n)
    profile: dict[str, Any] = {
        "sequence_length": len(symbols),
        "distinct_symbols": len(set(symbols)),
        "ngram_count": len(grams),
        "distinct_ngrams": len(set(grams)),
        "ngram_entropy": None,
        "top_ngram_share": None,
        "repetition_ratio": None,
        "oov_rate": None,
    }
    if not grams or len(symbols) < MIN_SYMBOLS_FOR_PROFILE:
        if symbols:
            profile["note"] = (
                f"below MIN_SYMBOLS_FOR_PROFILE ({MIN_SYMBOLS_FOR_PROFILE}); "
                "the statistics would describe the padding, not the operator"
            )
        return profile

    counts = Counter(grams)
    total = len(grams)
    profile["ngram_entropy"] = round(
        -sum((c / total) * math.log2(c / total) for c in counts.values()), 4
    )
    profile["top_ngram_share"] = round(counts.most_common(1)[0][1] / total, 4)
    # How much of the sequence is the operator repeating themselves, as opposed
    # to moving through distinct transitions.
    profile["repetition_ratio"] = round(1.0 - len(counts) / total, 4)
    if idf is not None:
        unseen = sum(1 for gram in set(grams) if gram not in idf)
        profile["oov_rate"] = round(unseen / len(set(grams)), 4)
    return profile
