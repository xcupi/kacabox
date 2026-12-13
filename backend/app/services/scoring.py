from typing import Any


def compute_verdict_and_score(indicators: list[dict[str, Any]]) -> tuple[str, int]:
    """Compute transparent 0-100 threat score and verdict from normalized indicators."""
    raw_score = sum(max(0, int(ind.get("score_weight", 0))) for ind in indicators)
    score = min(100, raw_score)

    has_malicious = any(ind.get("severity") == "malicious" for ind in indicators)
    if score >= 60 or (has_malicious and score >= 45):
        verdict = "malicious"
    elif score >= 20 or has_malicious:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return verdict, score


def aggregate_mitre_attack(indicators: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate unique MITRE ATT&CK tactics & techniques with supporting indicator titles."""
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for ind in indicators:
        tactic = ind.get("mitre_tactic")
        technique = ind.get("mitre_technique")
        if not tactic or not technique:
            continue
        key = (tactic, technique)
        if key not in grouped:
            grouped[key] = {
                "tactic": tactic,
                "technique_id": technique,
                "severity": ind.get("severity", "informative"),
                "indicators": [],
            }
        grouped[key]["indicators"].append(ind.get("title", ""))
        # Upgrade severity if a higher one maps to the same technique
        rank = {"informative": 1, "suspicious": 2, "malicious": 3}
        if rank.get(ind.get("severity", "informative"), 1) > rank.get(grouped[key]["severity"], 1):
            grouped[key]["severity"] = ind["severity"]

    return sorted(grouped.values(), key=lambda x: (x["tactic"], x["technique_id"]))
