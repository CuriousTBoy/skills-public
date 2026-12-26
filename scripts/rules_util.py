#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""规则、范围策略、豁免与通用小工具（无第三方依赖）。"""
from __future__ import annotations

import datetime as _dt
import fnmatch
import hashlib
import json
import os
import re

# 永远不进发布范围的硬排除（即使策略写了 allow 也先走这里）
HARD_DENY_PATTERNS = [
    "**/.venv/**", "**/venv/**", "**/node_modules/**", "**/__pycache__/**", "**/.git/**",
    "**/.pytest_cache/**", "**/.mypy_cache/**", "**/.ruff_cache/**", "**/.DS_Store", "**/Thumbs.db",
    "**/*.pyc", "**/*.pyo", "**/*.log", "**/*.bak", "**/*.tmp",
    "**/.env", "**/.env.*",
    "**/id_rsa*", "**/id_ed25519*", "**/id_ecdsa*", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx",
    "**/.npmrc", "**/.pypirc", "**/.netrc", "**/.docker/config.json", "**/cookies*",
]

BUILTIN_POLICIES = {
    "github-public": {
        "name": "builtin:github-public",
        "target": "github-public",
        "allowed": ["**"],
        "denied": ["docs/**", "**/docs/**", "data/**", "**/data/**", "**/real-*.png", "**/real-after-*.png"],
        "default_action": "allow",
    },
    "github-private": {
        "name": "builtin:github-private",
        "target": "github-private",
        "allowed": ["**"],
        "denied": ["data/**", "**/data/**", "**/real-*.png", "**/real-after-*.png"],
        "default_action": "allow",
    },
    "skill-market": {
        "name": "builtin:skill-market",
        "target": "skill-market",
        "allowed": ["SKILL.md", "skill.json", "ask_user_rules.json", "agents/**", "scripts/**", "references/**", "assets/**"],
        "denied": ["tests/**", "docs/**", "local/**", "reports/**", "evidence/**", "**/audit*.py"],
        "default_action": "review",
    },
    "send": {
        "name": "builtin:send",
        "target": "send",
        "allowed": ["**"],
        "denied": [],
        "default_action": "allow",
    },
    "platform-upload": {
        "name": "builtin:platform-upload",
        "target": "platform-upload",
        "allowed": ["**"],
        "denied": [],
        "default_action": "allow",
    },
}
TARGETS = list(BUILTIN_POLICIES.keys())
EXTERNAL_TARGETS = set(TARGETS)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 256), b""):
            h.update(chunk)
    return h.hexdigest()


def norm_rel(path: str) -> str:
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.strip("/")


def _glob_regex(pat: str):
    i, out = 0, ""
    while i < len(pat):
        c = pat[i]
        if pat[i:i + 3] == "**/":
            out += "(?:.*/)?"
            i += 3
            continue
        if pat[i:i + 2] == "**":
            out += ".*"
            i += 2
            continue
        if c == "*":
            out += "[^/]*"
        elif c == "?":
            out += "[^/]"
        else:
            out += re.escape(c)
        i += 1
    return re.compile("^" + out + "$", re.IGNORECASE)


def glob_match(path: str, pat: str) -> bool:
    return bool(_glob_regex(pat).match(norm_rel(path)))


def matches_any(path: str, patterns) -> bool:
    return any(glob_match(path, p) for p in patterns or [])


def load_json(path: str):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def rules_dir(script_dir: str) -> str:
    return os.path.join(script_dir, "rules")


def rules_fingerprint(rules_paths) -> str:
    parts = []
    for p in rules_paths:
        with open(p, "rb") as f:
            parts.append(sha256_bytes(f.read()))
    return sha256_text("|".join(parts))[:16]


def resolve_policy(target: str, state_dir: str, policy_path: str | None, name: str | None) -> dict:
    """优先级：显式 --policy > state/policies/<name>.json > 内置默认。"""
    if policy_path:
        pol = load_json(policy_path)
        pol["_source"] = policy_path
        return _normalize_policy(pol, target)
    if name:
        cand = os.path.join(state_dir, "policies", name + ".json")
        if os.path.isfile(cand):
            pol = load_json(cand)
            pol["_source"] = cand
            return _normalize_policy(pol, target)
    return dict(BUILTIN_POLICIES[target])


def _normalize_policy(pol: dict, target: str) -> dict:
    out = {
        "name": pol.get("name") or "custom",
        "target": pol.get("target") or target,
        "allowed": list(pol.get("allowed") or []),
        "denied": list(pol.get("denied") or []),
        "default_action": pol.get("default_action") or "review",
        "_source": pol.get("_source", "custom"),
        "notes": pol.get("notes", ""),
    }
    return out


def classify_scope(rel_path: str, policy: dict):
    """返回 (in_scope: bool, rule: str, reason: str)。规则：硬排除 > denied > allowed > default_action。"""
    rel = norm_rel(rel_path)
    if matches_any(rel, HARD_DENY_PATTERNS):
        return False, "scope.hard_deny", "命中硬排除（依赖目录/缓存/凭据文件名）"
    if matches_any(rel, policy.get("denied")):
        return False, "scope.denied", "命中策略禁止清单"
    if matches_any(rel, policy.get("allowed")):
        return True, "", ""
    action = policy.get("default_action", "review")
    if action == "allow":
        return True, "", ""
    if action == "deny":
        return False, "scope.not_allowed", "不在允许清单内"
    return False, "scope.review_required", "不在允许清单内，需人工确认"


def load_exemptions(state_dir: str):
    path = os.path.join(state_dir, "exemptions.json")
    if not os.path.isfile(path):
        return []
    try:
        data = load_json(path)
    except Exception:
        return []
    today = _dt.date.today().isoformat()
    out = []
    for e in data if isinstance(data, list) else []:
        if not isinstance(e, dict):
            continue
        exp = e.get("expires")
        if exp and str(exp) < today:
            continue
        if e.get("rule_id") == "*" or True:
            out.append(e)
    return out


def exemption_for(finding: dict, exemptions) -> dict | None:
    if finding.get("severity") == "P0":
        return None  # P0 永不允许豁免
    for e in exemptions:
        if e.get("rule_id") not in (None, "", finding.get("rule_id")):
            continue
        ep = norm_rel(str(e.get("path", "")))
        if ep and ep != finding.get("path"):
            continue
        es = e.get("content_sha256")
        if es and es != (finding.get("_content_sha256") or finding.get("content_sha256")):
            continue
        return e
    return None


def default_state_dir() -> str:
    env = os.environ.get("RELEASE_GUARD_HOME")
    if env:
        return os.path.expanduser(env)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "ReleaseGuard")
    return os.path.join(os.path.expanduser("~"), ".local", "share", "release-guard")


def ensure_state_dirs(state_dir: str):
    for sub in ("", "policies", "reports", "evidence", "work"):
        os.makedirs(os.path.join(state_dir, sub), exist_ok=True)


def fnmatch_rel(path: str, pat: str) -> bool:
    return fnmatch.fnmatch(norm_rel(path).lower(), pat.lower())