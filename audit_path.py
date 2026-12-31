#!/usr/bin/env python3
"""Audit skill text files (file or directory) for GitHub Actions / CLI use.

Static only, never executes audited text. Prints one line per file plus
GitHub Actions annotations when GITHUB_ACTIONS=true.
Exit 1 when any file verdict >= --fail-on (review|reject|never).
"""
import argparse, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from skill_audit_v0 import audit

EXTS = {".md", ".txt", ".py", ".js", ".ts", ".sh", ".json", ".yaml", ".yml", ".toml"}
RANK = {"pass": 0, "review": 1, "reject": 2}

def files(target: Path):
    if target.is_file():
        return [target]
    return sorted(p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in EXTS
                  and ".git" not in p.parts)

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--fail-on", choices=["review", "reject", "never"], default="reject")
    a = ap.parse_args()
    target = Path(a.path)
    if not target.exists():
        print(f"path not found: {target}"); return 2
    worst, rows = 0, []
    for f in files(target):
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            print(f"skip {f}: {e}"); continue
        r = audit(text); worst = max(worst, RANK[r["verdict"]])
        rows.append((f, r))
        print(f"{r['verdict']:6} score={r['score']:<3} {f} hits={','.join(r['hits']) or '-'}")
        if os.environ.get("GITHUB_ACTIONS") == "true" and r["verdict"] != "pass":
            kind = "error" if r["verdict"] == "reject" else "warning"
            print(f"::{kind} file={f}::skill-audit {r['verdict']} score={r['score']} hits={','.join(r['hits'])}")
    print(f"audited {len(rows)} file(s); worst={'pass review reject'.split()[worst]}")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write("## Skill audit\n\n| verdict | score | file | hits |\n|---|---|---|---|\n")
            for f, r in rows:
                fh.write(f"| {r['verdict']} | {r['score']} | {f} | {', '.join(r['hits']) or '-'} |\n")
            fh.write("\nStatic rule audit, AI-assisted; not a guarantee of safety.\n")
    return 1 if a.fail_on != "never" and worst >= RANK[a.fail_on] else 0

if __name__ == "__main__":
    raise SystemExit(main())
