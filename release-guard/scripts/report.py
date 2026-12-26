#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""报告渲染：机器可读 JSON（由 guard.py 写入）与人读 Markdown。"""
from __future__ import annotations

RESIDUAL_RISKS = [
    "未定义的敏感类别、隐写内容、加密载荷可能无法被规则识别；本工具只承诺约定范围内的全量覆盖与已知类别回归召回。",
    "未配置 OCR/ASR 适配器的图片、音视频与需要人工解析的 PDF 会被标记为未覆盖并阻断，不会静默放行。",
    "默认不调用任何云端 OCR/ASR/AI 服务（零外发）；如配置适配器，数据可能离开本机，需用户明确授权。",
    "发布后远端可能存在的副本、fork、缓存、搜索索引、已下载文件无法由本工具清除；本工具只核对可访问的远端位置。",
    "本技能只能约束通过本技能执行的发布动作，无法阻止用户或其他工具绕过直接上传。",
    "PASS 仅代表扫描结论，不等于发布授权；最终发布仍需人工确认。",
]


def _esc(s) -> str:
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def render_markdown(rep: dict) -> str:
    lines = []
    a = lines.append
    a("# 发布前安全审查报告 · %s" % _esc(rep.get("name") or rep.get("path")))
    a("")
    a("- 结论：**%s**%s" % (rep["verdict"], "（PASS ≠ 发布授权，仍需人工确认）" if rep["verdict"] == "PASS" else ""))
    a("- 扫描编号：`%s`　时间：%s　目标去向：`%s`" % (rep["scan_id"], rep["timestamp"], rep["target"]))
    a("- 扫描对象：`%s`" % _esc(rep["path"]))
    a("- 策略：`%s`（来源：%s）" % (rep.get("policy", {}).get("name"), rep.get("policy", {}).get("source")))
    a("- 扫描器版本：%s　规则指纹：`%s`" % (rep["scanner_version"], rep.get("rules_hash")))
    a("- 快照哈希：`%s`" % rep.get("snapshot_hash"))
    a("- 身份词库：%s" % ("已配置（加密存储）" if rep.get("identity_configured") else "未配置（仅使用通用规则）"))
    if rep.get("git"):
        g = rep["git"]
        a("- Git：HEAD `%s`，refs %s 个，对象 %s 个（blob %s / tree %s / commit %s / tag %s），不可达对象 %s 个" % (
            (g.get("head") or "无")[:12], g.get("refs_count"), g.get("objects_total"),
            g.get("by_type", {}).get("blob", 0), g.get("by_type", {}).get("tree", 0),
            g.get("by_type", {}).get("commit", 0), g.get("by_type", {}).get("tag", 0),
            g.get("unreachable_objects", 0)))
    a("")

    cov = rep.get("coverage", {})
    f = cov.get("files", {})
    o = cov.get("objects", {})
    a("## 覆盖率账本")
    a("")
    a("| 层 | 条目总数 | 完全覆盖 | 未覆盖 |")
    a("|---|---:|---:|---:|")
    a("| 文件（发布范围） | %s | %s | %s |" % (f.get("total", 0), f.get("full", 0), len(f.get("uncovered", []))))
    a("| 对象（派生/嵌套/Git 对象） | %s | %s | %s |" % (o.get("total", 0), o.get("full", 0), len(o.get("uncovered", []))))
    a("")
    a("- 全量覆盖：**%s**" % ("是" if cov.get("fully_covered") else "否"))
    unc = (f.get("uncovered") or []) + (o.get("uncovered") or [])
    if unc:
        a("")
        a("### 未覆盖条目（前 30 条）")
        a("")
        for it in unc[:30]:
            a("- `%s`（%s）状态 `%s`：%s" % (_esc(it.get("path")), it.get("kind"), it.get("state"), _esc(it.get("reason"))))
        if len(unc) > 30:
            a("- ……共 %d 条，完整列表见 report.json" % len(unc))
    a("")

    c = rep.get("counts", {})
    a("## 发现（按级别）")
    a("")
    a("P0 阻断 %s · P1 高 %s · P2 待确认 %s · P3 提示 %s（未决：P0 %s / P1 %s / P2 %s）" % (
        c.get("P0", 0), c.get("P1", 0), c.get("P2", 0), c.get("P3", 0),
        c.get("open_P0", 0), c.get("open_P1", 0), c.get("open_P2", 0)))
    a("")
    findings = rep.get("findings", [])
    if findings:
        a("| ID | 级别 | 规则 | 位置 | 说明 | 打码值 | 证据 | 状态 |")
        a("|---|---|---|---|---|---|---|---|")
        for fd in findings:
            loc = fd.get("path", "")
            if fd.get("line"):
                loc += ":%s" % fd["line"]
            if fd.get("col"):
                loc += ":%s" % fd["col"]
            a("| %s | %s | `%s` | `%s` | %s | `%s` | %s | %s |" % (
                fd.get("id"), fd.get("severity"), fd.get("rule_id"), _esc(loc),
                _esc(fd.get("message")), _esc(fd.get("value_mask")),
                fd.get("evidence_ref") or "-", fd.get("status")))
    else:
        a("未发现任何命中。")
    a("")

    if rep.get("exemptions_applied"):
        a("## 已应用豁免")
        a("")
        for e in rep["exemptions_applied"]:
            a("- `%s` on `%s`：%s（到期：%s）" % (e.get("rule_id"), _esc(e.get("path")), _esc(e.get("reason")), e.get("expires")))
        a("")

    if rep.get("skipped_dirs"):
        a("## 工作区中被硬排除（不参与发布、未扫描）的目录")
        a("")
        for d in rep["skipped_dirs"][:20]:
            a("- `%s`" % _esc(d))
        a("")

    a("## 残余风险")
    a("")
    for r in rep.get("residual_risks", RESIDUAL_RISKS):
        a("- %s" % r)
    a("")
    a("## 发布前人工确认清单")
    a("")
    a("- [ ] 本报告针对的是即将发布的**同一快照**（哈希 `%s`）；如文件已改动，请重新扫描。" % rep.get("snapshot_hash"))
    a("- [ ] 所有 P0/P1 已整改或已按规则处理后重扫；P2 已逐条确认。")
    a("- [ ] 未覆盖条目已处理（启用 OCR/人工复核/移除该文件），不存在静默跳过。")
    if rep.get("verdict") == "PASS":
        a("- [ ] 我已阅读上述残余风险，同意按当前范围发布。")
    a("")
    return "\n".join(lines)