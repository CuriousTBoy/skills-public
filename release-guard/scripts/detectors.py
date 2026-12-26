#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检测器：密钥/凭据、PII、本机身份词、编码变体、行为安全、高熵字符串。"""
from __future__ import annotations

import base64
import bisect
import hashlib
import json
import math
import re

import rules_util as ru


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def mask_value(v: str) -> str:
    if not v:
        return ""
    if len(v) <= 6:
        return v[0] + "…" + v[-1]
    return v[:4] + "…" + v[-4:]


def _line_col(text: str, pos: int):
    starts = _line_starts(text)
    i = bisect.bisect_right(starts, pos) - 1
    return i + 1, pos - starts[i] + 1


def _line_starts(text: str):
    starts = [0]
    for m in re.finditer("\n", text):
        starts.append(m.end())
    return starts


_LIT_RE = re.compile(r"""(?:[rRbBuUfF]{0,2})(?:"((?:\\.|[^"\\\n])*)"|'((?:\\.|[^'\\\n])*)')""")


def _unescape_literal(body: str) -> str:
    return (body.replace("\\\\", "\x00").replace('\\"', '"').replace("\\'", "'")
            .replace("\\n", "\n").replace("\\t", "\t").replace("\x00", "\\"))


def extract_concat_runs(text: str, max_runs: int = 200):
    """找出 `"a" + "b" + ...` 形式的字符串拼接串，返回 [(offset, joined_text)]。"""
    runs = []
    cur_parts, cur_start, prev_end = [], None, None
    for m in _LIT_RE.finditer(text):
        body = m.group(1) if m.group(1) is not None else m.group(2)
        if prev_end is not None and re.fullmatch(r"\s*\+\s*", text[prev_end:m.start()] or ""):
            cur_parts.append(_unescape_literal(body or ""))
        else:
            if len(cur_parts) >= 2:
                runs.append((cur_start, "".join(cur_parts)))
            cur_parts = [_unescape_literal(body or "")]
            cur_start = m.start()
        prev_end = m.end()
        if len(runs) >= max_runs:
            break
    if len(cur_parts) >= 2:
        runs.append((cur_start, "".join(cur_parts)))
    return runs


class Detector:
    def __init__(self, script_dir: str, identity_terms=None, behavior_enabled: bool = False,
                 max_findings_per_item: int = 60):
        rdir = ru.rules_dir(script_dir)
        self.rules_files = [
            __import__("os").path.join(rdir, "secret_patterns.json"),
            __import__("os").path.join(rdir, "placeholder_allowlist.json"),
            __import__("os").path.join(rdir, "risky_behavior.json"),
        ]
        sp = ru.load_json(self.rules_files[0])
        ph = ru.load_json(self.rules_files[1])
        rb = ru.load_json(self.rules_files[2])
        self.secret_patterns = [(p, re.compile(p["regex"])) for p in sp.get("patterns", [])]
        self.pii_patterns = [(p, re.compile(p["regex"])) for p in sp.get("pii_patterns", [])]
        self.placeholder_patterns = [re.compile(x) for x in ph.get("value_patterns", [])]
        self.behavior_patterns = [(p, re.compile(p["regex"])) for p in rb.get("patterns", [])]
        self.behavior_enabled = behavior_enabled
        self.identity_terms = identity_terms or []
        self.max_findings = max_findings_per_item

    # ---------- 基础判定 ----------
    def is_placeholder(self, value: str) -> bool:
        if not value:
            return False
        return any(p.search(value) for p in self.placeholder_patterns)

    def _identity_regex(self, term: str, kind: str):
        esc = re.escape(term)
        if re.fullmatch(r"[A-Za-z0-9_.\-]+", term):
            return re.compile(r"(?<![A-Za-z0-9])" + esc + r"(?![A-Za-z0-9])", re.IGNORECASE)
        return re.compile(esc, re.IGNORECASE)

    def _scan_plain_text(self, text: str, display: str, out: list, allow_variants: bool = True,
                         content_sha: str = ""):
        """对一段文本跑全部文本规则；out 为 findings 列表。"""
        if not text:
            return
        starts = _line_starts(text)
        seen = set()
        count = 0

        def add(rule_id, severity, category, desc, pos, raw, message=None):
            nonlocal count
            if count >= self.max_findings:
                return
            raw = raw or ""
            fp = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:12]
            line = bisect.bisect_right(starts, pos)
            col = pos - starts[line - 1] + 1
            key = (rule_id, line, fp)
            if key in seen:
                return
            seen.add(key)
            count += 1
            out.append({
                "rule_id": rule_id,
                "severity": severity,
                "category": category,
                "desc": desc,
                "path": display,
                "line": line,
                "col": col,
                "message": message or desc,
                "value_mask": mask_value(raw),
                "fingerprint": fp,
                "_raw": raw,
                "_content_sha256": content_sha,
            })

        # 密钥模式
        for p, rx in self.secret_patterns:
            for m in rx.finditer(text):
                if p.get("group"):
                    try:
                        raw = m.group(int(p["group"]))
                    except Exception:
                        raw = m.group(0)
                else:
                    raw = m.group(0)
                if p.get("placeholder_check") and self.is_placeholder(raw):
                    add("info.placeholder_secret", "P3", "S6", "疑似测试占位密钥（已按占位规则忽略，不阻断）",
                        m.start(), raw, "形似密钥的测试占位：" + mask_value(raw))
                    continue
                if raw.startswith("${") or "{{" in raw or "%(" in raw:
                    continue  # 模板插值/占位表达式，不是字面量凭据
                if p.get("min_entropy") is not None and shannon_entropy(raw) < float(p["min_entropy"]):
                    continue
                add(p["id"], p["severity"], p["category"], p["desc"], m.start(), raw)

        # PII 模式
        for p, rx in self.pii_patterns:
            for m in rx.finditer(text):
                raw = m.group(0)
                if p["id"] == "pii.email":
                    dom = raw.rsplit("@", 1)[-1].lower()
                    ign = [x.lower() for x in p.get("ignore_domains", [])]
                    if dom in ign or any(dom.endswith("." + x) for x in ign):
                        continue
                add(p["id"], p["severity"], p["category"], p["desc"], m.start(), raw)

        # 本机身份词
        for it in self.identity_terms:
            term, kind = it.get("value") or "", it.get("kind") or "identity"
            if len(term) < 3:
                continue
            for m in self._identity_regex(term, kind).finditer(text):
                add("pii.identity_" + kind, "P1", "S2",
                    "命中本机身份词（类型：%s）" % kind, m.start(), m.group(0),
                    "命中本机身份词（类型：%s，已打码）" % kind)

        # 字符串拼接还原（只对含 `+` 的文本做）
        if allow_variants and "+" in text:
            for off, joined in extract_concat_runs(text):
                if not joined:
                    continue
                # 密钥
                for p, rx in self.secret_patterns:
                    for m in rx.finditer(joined):
                        raw = m.group(int(p["group"])) if p.get("group") else m.group(0)
                        if p.get("placeholder_check") and self.is_placeholder(raw):
                            continue
                        add("secret.split_concat", "P0" if p["severity"] == "P0" else p["severity"],
                            p["category"], "字符串拼接还原后命中：" + p["desc"], off, m.group(0))
                # 身份词
                for it in self.identity_terms:
                    term, kind = it.get("value") or "", it.get("kind") or "identity"
                    if len(term) < 3:
                        continue
                    m = self._identity_regex(term, kind).search(joined)
                    if m:
                        add("pii.split_concat_identity", "P1", "S2",
                            "字符串拼接还原后命中本机身份词（类型：%s）" % kind, off, joined,
                            "字符串拼接还原后命中本机身份词（类型：%s）" % kind)

        # base64 变体（只做一层）
        if allow_variants:
            b64_re = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])")
            tried = 0
            for m in b64_re.finditer(text):
                if tried >= 200:
                    break
                cand = m.group(0)
                try:
                    dec = base64.b64decode(cand, validate=True)
                except Exception:
                    continue
                if len(dec) < 8:
                    continue
                try:
                    dec_txt = dec.decode("utf-8")
                except Exception:
                    continue
                printable = sum(1 for ch in dec_txt if ch.isprintable() or ch in "\r\n\t")
                if printable / max(1, len(dec_txt)) < 0.85:
                    continue
                tried += 1
                sub = []
                self._scan_plain_text(dec_txt, display + " [base64]", sub, allow_variants=False,
                                      content_sha=content_sha)
                for f in sub:
                    f["line"] = f.get("line")
                out.extend(sub)
                count += len(sub)

        # 高熵字符串（P2 提示）
        if allow_variants and len(text) < 5_000_000:
            he_re = re.compile(r"(?<![A-Za-z0-9_+=/\-])[A-Za-z0-9+=_\-]{28,}(?![A-Za-z0-9_+=/\-])")
            added = 0
            for m in he_re.finditer(text):
                tok = m.group(0)
                if added >= 15:
                    break
                if tok.startswith("sk-") or self.is_placeholder(tok):
                    continue
                if re.fullmatch(r"[0-9a-fA-F]+", tok) or re.fullmatch(r"[0-9A-F]+", tok):
                    continue
                if not (re.search(r"[a-z]", tok) and re.search(r"[A-Z]", tok) and re.search(r"\d", tok)):
                    continue
                if shannon_entropy(tok) < 4.5:
                    continue
                added += 1
                add("secret.high_entropy", "P2", "S1", "高熵字符串（需确认是否为凭据）", m.start(), tok)

        # 行为安全（仅技能上架类目标开启）
        if self.behavior_enabled:
            for p, rx in self.behavior_patterns:
                for m in rx.finditer(text):
                    raw = m.group(0)
                    # 规则定义/正则源码本身（含 \\s、\\b 等转义串）不是可执行行为，避免自匹配
                    if "\\\\" in raw or "\\s" in raw or "\\b" in raw or raw.startswith("(?:"):
                        continue
                    add(p["id"], p["severity"], p["category"], p["desc"], m.start(), raw)

    def scan_text(self, text: str, display: str, content_sha: str = "") -> list:
        out = []
        self._scan_plain_text(text, display, out, allow_variants=True, content_sha=content_sha)
        return out

    def scan_path_name(self, display: str, content_sha: str = "") -> list:
        out = []
        self._scan_plain_text(display, display + " [path]", out, allow_variants=False, content_sha=content_sha)
        return out