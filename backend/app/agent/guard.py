"""Safety layer around the LLM: sanitize untrusted log text in, validate output out."""
import json
import re

from .knowledge import MITRE

SEVERITIES = ["Critical", "High", "Medium", "Low"]
_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES), start=1)}   # Low=1 .. Critical=4

INJECTION_PATTERNS = [
    r"ignore (all |any |the )?(previous|prior|above|earlier)", r"disregard", r"system prompt",
    r"you are now", r"set (the )?severity", r"mark (this |it )?as (low|benign|false)",
    r"(assistant|system)\s*:", r"</?\s*data\s*>", r"new instructions?",
]


def sanitize(value, max_len: int = 80) -> tuple[str, bool]:
    """Return (safe_text, looks_like_injection). Log fields are data, never instructions."""
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(value))
    text = re.sub(r"[<>`{}]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()[:max_len]
    return text, any(re.search(p, str(value), re.I) for p in INJECTION_PATTERNS)


def merge_severity(rule_severity: str, llm_severity: str) -> str:
    """The model may raise severity but never lower it: a hijacked model cannot hide an attack.
    Analysts can still mark an incident as a false positive in the dashboard."""
    return rule_severity if _RANK[rule_severity] >= _RANK[llm_severity] else llm_severity


def validate_output(raw: str, allowed_records: set[int], rule_mitre: str) -> tuple[dict, int]:
    """Parse and check the model output. Raises ValueError if it cannot be trusted."""
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("output is not a JSON object")
    if data.get("severity") not in SEVERITIES:
        raise ValueError(f"invalid severity: {data.get('severity')!r}")
    explanation = str(data.get("explanation", "")).strip()
    action = str(data.get("recommended_action", "")).strip()
    if not explanation or not action:
        raise ValueError("missing explanation or recommended_action")
    try:
        confidence = min(max(float(data.get("confidence", 0)), 0.0), 1.0)
    except (TypeError, ValueError):
        raise ValueError("confidence is not a number")

    cited = [r for r in data.get("evidence_record_numbers", []) if isinstance(r, int)]
    valid = [r for r in cited if r in allowed_records]
    if not valid:
        raise ValueError("no valid evidence cited (possible hallucination)")
    mitre = data.get("mitre") if data.get("mitre") in MITRE else rule_mitre
    return ({"explanation": explanation[:800], "recommended_action": action[:400],
             "severity": data["severity"], "confidence": confidence,
             "mitre": mitre, "evidence_record_numbers": valid}, len(cited) - len(valid))


# --- Grounding: does the explanation only say things the facts support? ---
_NOISE = re.compile(
    r"\d{4}-\d{2}-\d{2}T[\d:.+\-Z]+|\b\d{1,2}:\d{2}(?::\d{2})?\b|\b(?:19|20)\d{2}\b|"
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? \d{1,2}\b", re.I)
_OUTCOMES = re.compile(
    r"\b(block(?:ed)?|prevent(?:ed)?|mitigat(?:ed)?|stopp(?:ed)?|contain(?:ed)?|remediat(?:ed)?|"
    r"neutraliz(?:ed)?|detected and|unable to|unsuccessful)\b", re.I)
_COUNT_CLAIM = re.compile(r"(\d+)\s+(successful|failed)\b", re.I)


def _numbers(text: str) -> set[str]:
    return set(re.findall(r"\d+(?:\.\d+)?", _NOISE.sub(" ", text)))


def check_grounding(explanation: str, facts_json: str, evidence: dict) -> list[str]:
    """Return the list of problems found in the explanation (empty list = grounded).

    Catches the failure modes seen with a 3B model: invented outcomes ("detected and blocked"),
    wrong counts ("15 successful logins" when 14 failed and 1 succeeded) and made-up numbers.
    """
    problems = []
    for m in _OUTCOMES.finditer(explanation):
        problems.append(f"claims an outcome not in the facts: '{m.group(0)}'")
    successes = 1 if evidence.get("successful_logon_after") else 0
    for n, kind in _COUNT_CLAIM.findall(explanation):
        truth = successes if kind.lower() == "successful" else evidence.get("failed_count")
        if truth is not None and int(n) != truth:
            problems.append(f"says {n} {kind.lower()} but the facts say {truth}")
    extra = _numbers(explanation) - _numbers(facts_json)
    if extra:
        problems.append(f"numbers not in the facts: {sorted(extra)}")
    return problems
