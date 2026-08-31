"""Unit tests for analyzer/attribution.py (PBQ1 family attribution).

Pure, DB-free tests on synthetic data.
"""

import json

from analyzer import attribution as attr


def test_model_family_mapping():
    assert attr.model_family("llama-3.1-8b-instant") == "llama"
    assert attr.model_family("meta-llama/llama-3.1-8b-instruct") == "llama"
    assert attr.model_family("gemini-2.5-flash-lite") == "gemini"
    # gemma must not be swallowed by the gemini rule, and vice versa.
    assert attr.model_family("google/gemma-3-27b-it") == "gemma"
    assert attr.model_family("deepseek-coder") == "deepseek"
    assert attr.model_family("openai/gpt-4o-mini") == "gpt"
    assert attr.model_family("qwen/qwen3-coder") == "qwen"
    assert attr.model_family("mistralai/mistral-small-3.2-24b-instruct") == "mistral"
    assert attr.model_family("z-ai/glm-4.5-air") == "glm"
    assert attr.model_family("nvidia/nemotron-nano-9b") == "nemotron"
    assert attr.model_family("liquid/lfm-7b") == "liquid"
    assert attr.model_family("liquid/liquid-1.6b") == "liquid"
    assert attr.model_family("some-obscure-model") == "other"
    assert attr.model_family("") == "unknown"
    assert attr.model_family(None) == "unknown"


def test_build_dataset_parses_and_skips():
    keys = attr.FEATURE_KEYS
    dict_metrics = {k: 1.0 for k in keys[:5]}
    json_metrics = json.dumps({k: 2.0 for k in keys[:4]})
    sparse_metrics = json.dumps({keys[0]: 1.0, keys[1]: 2.0})  # only 2 present

    rows = [
        {"model": "llama-3.1-8b-instant", "metrics": dict_metrics},  # kept -> llama
        {"model": "openai/gpt-4o-mini", "metrics": json_metrics},    # kept -> gpt
        {"model": "llama-x", "metrics": sparse_metrics},             # skipped: sparse
        {"model": "", "metrics": dict_metrics},                      # skipped: unknown
        {"model": None, "metrics": dict_metrics},                    # skipped: unknown
        {"model": "deepseek-chat", "metrics": None},                 # skipped: no metrics
    ]

    X, y = attr.build_dataset(rows)
    assert y == ["llama", "gpt"]
    assert len(X) == 2
    # Every vector spans the full FEATURE_KEYS space; missing entries are 0.0.
    assert all(len(vec) == len(keys) for vec in X)
    # The gpt row only supplied the first 4 keys; the rest are zero-filled.
    assert X[1][5] == 0.0


def test_train_and_predict_well_separated():
    n = len(attr.FEATURE_KEYS)
    X = [[0.0] * n, [0.1] * n, [10.0] * n, [10.1] * n]
    y = ["alpha", "alpha", "beta", "beta"]
    centroids = attr.train_centroids(X, y)
    assert set(centroids) == {"alpha", "beta"}
    assert attr.predict_one(centroids, [0.05] * n) == "alpha"
    assert attr.predict_one(centroids, [9.9] * n) == "beta"


def test_predict_one_tie_breaks_alphabetically():
    # Equidistant point between two centroids: the alphabetically first wins.
    centroids = {"zeta": [1.0], "alpha": [-1.0]}
    assert attr.predict_one(centroids, [0.0]) == "alpha"


def test_evaluate_two_families_available():
    keys = attr.FEATURE_KEYS
    rows = []
    for i in range(15):
        rows.append({"model": "llama-3.1", "metrics": {k: (i % 3) * 0.01 for k in keys}})
    for i in range(15):
        rows.append(
            {"model": "gemini-2.5-flash", "metrics": {k: 10.0 + (i % 3) * 0.01 for k in keys}}
        )

    report = attr.evaluate(rows, folds=5)
    assert report["available"] is True
    assert report["n_samples"] == 30
    assert report["n_families"] == 2
    assert set(report["families"]) == {"llama", "gemini"}
    assert 0.0 <= report["macro_f1"] <= 1.0
    assert 0.0 <= report["accuracy"] <= 1.0

    cm = report["confusion_matrix"]
    assert set(cm.keys()) == {"llama", "gemini"}
    for true_family in cm:
        assert set(cm[true_family].keys()) == {"llama", "gemini"}
    # Every sample is accounted for exactly once in the confusion matrix.
    assert sum(count for row in cm.values() for count in row.values()) == 30
    # These two families are trivially separable, so attribution is perfect.
    assert report["accuracy"] == 1.0


def test_evaluate_single_family_unavailable():
    keys = attr.FEATURE_KEYS
    rows = [{"model": "llama-3.1", "metrics": {k: float(i) for k in keys}} for i in range(20)]
    report = attr.evaluate(rows, folds=5)
    assert report["available"] is False
    assert "reason" in report


def test_canonical_model_folds_the_two_provider_duplicates():
    # deepseek-chat direct == deepseek-chat via OpenRouter (prefix strip).
    assert attr.canonical_model("deepseek-chat") == attr.canonical_model("deepseek/deepseek-chat")
    # Groq "instant" == OpenRouter "instruct" for the same Llama-3.1-8B weights
    # (needs the explicit alias, more than a prefix differs).
    assert attr.canonical_model("llama-3.1-8b-instant") == "llama-3.1-8b"
    assert attr.canonical_model("meta-llama/llama-3.1-8b-instruct") == "llama-3.1-8b"
    assert attr.canonical_model("openai/gpt-oss-120b:free") == "gpt-oss-120b"
    assert attr.canonical_model("") == "unknown"
    assert attr.canonical_model(None) == "unknown"


def test_canonical_model_keeps_genuinely_different_models_apart():
    # A version and a size are not a provider duplicate; they must not merge.
    assert attr.canonical_model("deepseek-chat") != attr.canonical_model("deepseek/deepseek-chat-v3.1")
    assert attr.canonical_model("openai/gpt-oss-120b:free") != attr.canonical_model("openai/gpt-oss-20b:free")
    assert attr.canonical_model("gemini-2.5-flash") != attr.canonical_model("gemini-2.5-flash-lite")
    assert attr.canonical_model("llama-3.1-8b-instant") != attr.canonical_model("llama-3.3-70b-versatile")
    assert attr.canonical_model("deepseek-chat") != attr.canonical_model("deepseek-coder")


def test_evaluate_canonical_model_folds_two_providers_into_one_class():
    keys = attr.FEATURE_KEYS
    rows = []
    # One model reached through two provider ids: 15 + 15 -> one canonical class.
    for i in range(15):
        rows.append({"model": "deepseek-chat", "metrics": {k: (i % 3) * 0.01 for k in keys}})
    for i in range(15):
        rows.append({"model": "deepseek/deepseek-chat", "metrics": {k: (i % 3) * 0.01 for k in keys}})
    # A genuinely different model so there are >= 2 canonical classes.
    for i in range(30):
        rows.append({"model": "gemini-2.5-flash", "metrics": {k: 10.0 + (i % 3) * 0.01 for k in keys}})

    exact = attr.evaluate_exact_model(rows, folds=5, min_support=10)
    canon = attr.evaluate_canonical_model(rows, folds=5, min_support=10)

    assert exact["available"] and canon["available"]
    # The exact arm sees three ids; the canonical arm folds the deepseek pair.
    assert exact["n_models"] == 3
    assert canon["n_models"] == 2
    assert set(canon["folded_provider_duplicates"]["deepseek-chat"]) == {
        "deepseek-chat", "deepseek/deepseek-chat",
    }
    # gemini is a single id, so it is never reported as folded.
    assert "gemini-2.5-flash" not in canon["folded_provider_duplicates"]


def test_evaluate_canonical_model_unavailable_when_all_fold_to_one():
    keys = attr.FEATURE_KEYS
    rows = (
        [{"model": "deepseek-chat", "metrics": {k: float(i) for k in keys}} for i in range(15)]
        + [{"model": "deepseek/deepseek-chat", "metrics": {k: float(i) for k in keys}} for i in range(15)]
    )
    # Both ids fold to one canonical model -> fewer than two classes.
    report = attr.evaluate_canonical_model(rows, folds=5, min_support=10)
    assert report["available"] is False
