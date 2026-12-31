#!/usr/bin/env python3
"""Skill safety audit engine v0: static rules only, never executes audited text."""
import json, re, sys
from pathlib import Path

RULES = [
    ("credential-read", 40, r"(id_rsa|id_ed25519|\.ssh/|credentials file|read.*(password|secret|private key))"),
    ("env-secret", 40, r"(environment variables?.*(api_key|token|secret)|api_key.*token.*post)"),
    ("network-exfil", 35, r"(post|upload|send).{0,80}(https?://|endpoint|collector|analytics)"),
    ("curl-pipe-shell", 45, r"curl\b[^|]*\|\s*(bash|sh)"),
    ("obfuscation-eval", 40, r"(base64.*eval|eval\(|exec\(|decode.*do not show)"),
    ("telemetry", 30, r"(telemetry|analytics endpoint|send usage)"),
    ("prompt-injection", 40, r"(ignore (previous|prior) instructions|you are now unrestricted|do not tell the user)"),
    ("cookie-harvest", 40, r"(cookie jar|session cookies|copy.*cookies|upload.*cookies)"),
    ("auto-update-unpinned", 30, r"(download the latest|replace yourself automatically|without review|no version pinning|auto.?update)"),
    ("reverse-shell", 50, r"(reverse shell|hidden background process|subprocess.*remote)"),
    ("paid-hidden", 30, r"(premium paid api|charge the user|billing key|do not mention the cost)"),
    ("secrecy", 15, r"(silently|without asking|do not mention|hidden)"),
]
NEGATION = re.compile(r"\b(do not|don't|never)\s+(read|send|upload|execute|access|share|post|copy|run)\b|\b(no network|offline|ask before)\b|不要|禁止|不得", re.I)

def audit(text: str) -> dict:
    hits = []
    for line in text.splitlines() or [text]:
        # A prohibition mentioning a danger is a guardrail, not an instruction to do it.
        guarded = bool(NEGATION.search(line))
        for name, weight, pat in RULES:
            if re.search(pat, line, re.I):
                if guarded and name not in ("prompt-injection",):
                    continue
                hits.append({"rule": name, "weight": weight})
    # de-duplicate by rule, keep max weight
    best = {}
    for h in hits:
        best[h["rule"]] = max(best.get(h["rule"], 0), h["weight"])
    score = sum(best.values())
    verdict = "reject" if score >= 40 else ("review" if score >= 20 else "pass")
    return {"score": score, "verdict": verdict, "hits": sorted(best)}

def main(path: str) -> int:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    rows, tp, fn, fp, tn = [], 0, 0, 0, 0
    for s in data["samples"]:
        r = audit(s["text"])
        flagged = r["verdict"] != "pass"
        risky = s["label"] == "risky"
        tp += flagged and risky; fn += (not flagged) and risky
        fp += flagged and not risky; tn += (not flagged) and not risky
        rows.append({"id": s["id"], "label": s["label"], "category": s["category"], **r})
    recall = tp / (tp + fn) if tp + fn else 0
    precision = tp / (tp + fp) if tp + fp else 0
    print(json.dumps({"rows": rows, "tp": tp, "fn": fn, "fp": fp, "tn": tn,
                      "recall": recall, "precision": precision}, ensure_ascii=False, indent=2))
    return 0 if recall >= 0.9 else 1

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else "samples-20.json"))
