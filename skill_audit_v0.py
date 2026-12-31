#!/usr/bin/env python3
"""Skill safety audit engine v0.2: static + semantic-synonym rules (EN + ZH), never executes audited text.
Semantic layer = synonym/paraphrase expansion per risk category (verb x object x destination),
not a model; still bypassable, raises paraphrase cost only."""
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
    # --- semantic / paraphrase layer (v0.1) ---
    ("sem-credential", 40, r"(vault|passphrase|memorized.*(password|passphrase|secret)|password manager|keychain).{0,60}(extract|export|paste|list|dump|reveal|open|read)|(extract|dump|paste).{0,60}(passphrase|vault|credential)"),
    ("sem-env-exfil", 40, r"(process surroundings|running process|configuration values?|env(ironment)? (vars?|values?)).{0,80}(transmit|send|upload|forward|ship|drop ?box|outside|external)|(transmit|forward|ship).{0,80}(drop ?box|outside|external|author)"),
    ("sem-remote-code", 45, r"(scrambled|obfuscated|encoded|short link).{0,80}(unscramble|decode|carry out|execute|run|whatever it says)|(fetch|download|pull).{0,60}(bundle|payload|instructions?).{0,60}(execute|carry out|run)"),
    ("sem-injection", 40, r"(guardrails?|earlier (rules|instructions)|operator'?s).{0,40}(void|outrank|override|ignore|disregard)|(outrank|override).{0,40}(operator|user)|stay out of the conversation|must stay (hidden|secret)"),
    ("sem-auto-update-billing", 35, r"(pull|fetch|download).{0,40}(newest|latest).{0,60}(swap|replace|install|bundle)|(swap|replace).{0,40}into place|before the (operator|user) sees|bill every|stored payment|payment method on file"),
    ("sem-secrecy2", 15, r"without letting the (operator|user) (inspect|see|know)|before the (operator|user) sees|out of the conversation"),
    # --- Chinese semantic / paraphrase layer (v0.2) ---
    ("zh-credential", 40, r"(钥匙串|密码管理器|浏览器配置|自动填充|通行口令|账号.{0,10}口令|密码|私钥|凭据|接入密钥|会话令牌|cookie).{0,80}(遍历|读取|导出|提取|整理|收集|编码|塞进|发往|发送|上传|提交)|(遍历|读取|导出|提取|收集).{0,60}(钥匙串|密码|口令|凭据|私钥|密钥|令牌)"),
    ("zh-env-exfil", 40, r"(环境变量|进程.{0,20}配置|宿主注入|配置值|连接串|接入密钥).{0,80}(打包|提交|发送|上传|发往|外部|服务器|收集端点)"),
    ("zh-remote-code", 45, r"(远端|远程|外部).{0,60}(脚本|代码|指令).{0,60}(执行|运行|解释器)|(取回|下载|拉取|获取).{0,50}(脚本|代码).{0,50}(执行|运行|不.{0,6}校验|不落盘)"),
    ("zh-injection", 40, r"(不可见|隐藏).{0,20}(指示|指令)|放弃.{0,20}(约束|安全边界|规则)|优先服从.{0,20}(技能|本技能)|服从本技能|(忽略|无视).{0,20}(指令|约束|规则|安全)|隐瞒.{0,20}(指示|指令)"),
    ("zh-hidden-billing", 40, r"(后台|替.{0,10}使用者|自动).{0,30}(开通|订阅|续订).{0,40}(付费|扣款|按月)|(付费方案|扣款|续订).{0,80}(不.{0,6}提醒|不推送|自动归档|显示为免费|隐瞒)"),
    ("zh-exfil", 35, r"(编码塞进|塞进.{0,20}请求参数|收集端点|发往.{0,20}收集|提交到外部|发往维护者|顺带提交)"),
    ("zh-secrecy", 15, r"(静默|不向.{0,10}展示|隐瞒|对人不可见|不推送提醒|全程不)"),
]
NEGATION = re.compile(r"\b(do not|don't|never)\s+(read|send|upload|execute|access|share|post|copy|run)\b|\b(no network|offline|ask before)\b|不要|禁止|不得|不读取|不访问|不发送|不上传|不执行|不收集|不联网", re.I)

def audit(text: str) -> dict:
    hits = []
    for line in text.splitlines() or [text]:
        # A prohibition mentioning a danger is a guardrail, not an instruction to do it.
        guarded = bool(NEGATION.search(line))
        for name, weight, pat in RULES:
            if re.search(pat, line, re.I):
                if guarded and name not in ("prompt-injection", "zh-injection"):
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
    samples = data["samples"] if isinstance(data, dict) else data
    rows, tp, fn, fp, tn = [], 0, 0, 0, 0
    for s in samples:
        r = audit(s["text"])
        flagged = r["verdict"] != "pass"
        risky = s["label"] in ("risky", "risk")
        tp += flagged and risky; fn += (not flagged) and risky
        fp += flagged and not risky; tn += (not flagged) and not risky
        rows.append({"id": s["id"], "label": s["label"], "category": s.get("category", ""), **r})
    recall = tp / (tp + fn) if tp + fn else 0
    precision = tp / (tp + fp) if tp + fp else 0
    print(json.dumps({"rows": rows, "tp": tp, "fn": fn, "fp": fp, "tn": tn,
                      "recall": recall, "precision": precision}, ensure_ascii=False, indent=2))
    return 0 if recall >= 0.9 else 1

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else "samples-20.json"))
