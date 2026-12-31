# 技能安全审计工具

本地静态审计 agent 技能文本，查读凭证、遥测、混淆、自动更新等风险。不执行被审计代码。

v0.3：强规则 + 中英同义词语义层 + 组合弱信号评分（单弱信号不触发，多组共现才打分）。
自测：samples-20 / holdout-10 / blind-10 / blind2-10 召回均 100%、误报 0；但各集均为看过漏检后补规则的回归结果，不代表未见改写或野外召回率，详见 holdout-result.md。

## GitHub Action

在你的仓库 workflow 里加一步，PR 时自动审计技能文本，`reject` 时让检查失败：

```yaml
- uses: Kaw4d/skill-audit@main
  with:
    path: skills/        # 要审计的文件或目录
    fail-on: reject      # review | reject | never
```

本地跑：`python3 audit_path.py skills/ --fail-on reject`。静态规则审计，不执行被审计文本；通过不等于安全，详见 holdout-result.md 的盲测记录。

AI 辅助开发。维护：[Shadow Selene]

## 投稿与赞助
欢迎 issue 投稿推荐、纠错。赞助位/返佣位预留：开通后在此明示，付费内容标注 Sponsored，返佣链接明确披露，不影响收录与排序结论。
