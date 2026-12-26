#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""release-guard CLI：发布前全量安全审查（覆盖账本 + 规则检测 + fail-closed 判定）。

子命令：scan / identity / evidence / exempt / policy init / verify-snapshot / purge / version
"""
from __future__ import annotations

import sys
sys.dont_write_bytecode = True  # 不在技能目录生成 __pycache__（避免污染自审与发布物）

import argparse
import datetime as dt
import hashlib
import json
import os
import random
import re
import string
import time
import uuid

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import dpapi  # noqa: E402
import rules_util as ru  # noqa: E402
import detectors  # noqa: E402
import extractors as ex  # noqa: E402
import gitscan  # noqa: E402
import report as rp  # noqa: E402

SCANNER_VERSION = "0.1.0"
SEV_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
EXTERNAL = ru.EXTERNAL_TARGETS
DEFAULT_CONFIG = {
    "max_file_bytes": ex.DEFAULT_LIMITS["max_file_bytes"],
    "archive_max_depth": ex.DEFAULT_LIMITS["archive_max_depth"],
    "archive_max_entries": ex.DEFAULT_LIMITS["archive_max_entries"],
    "archive_max_total": ex.DEFAULT_LIMITS["archive_max_total"],
    "archive_max_single": ex.DEFAULT_LIMITS["archive_max_single"],
    "retention_days": 30,
}


# --------------------------------------------------------------------------
# 配置 / 身份词库 / 证据
# --------------------------------------------------------------------------
def load_config(state_dir: str) -> dict:
    path = os.path.join(state_dir, "config.json")
    cfg = dict(DEFAULT_CONFIG)
    if os.path.isfile(path):
        try:
            cfg.update(ru.load_json(path))
        except Exception:
            pass
    else:
        try:
            os.makedirs(state_dir, exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
        except Exception:
            pass
    return cfg


def limits_from_config(cfg: dict) -> dict:
    return {k: cfg[k] for k in ex.DEFAULT_LIMITS if k in cfg}


def load_identity(state_dir: str):
    path = os.path.join(state_dir, "identity.json.dpapi")
    if not os.path.isfile(path):
        return [], False
    data = json.loads(dpapi.unprotect_file(path).decode("utf-8"))
    terms = [t for t in data.get("terms", []) if isinstance(t, dict) and t.get("value")]
    return terms, True


def identity_digest(terms) -> str:
    text = "\n".join(sorted("%s:%s" % (t.get("kind", ""), t.get("value", "")) for t in terms))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


# --------------------------------------------------------------------------
# 扫描会话
# --------------------------------------------------------------------------
class Session:
    def __init__(self, detector, policy, target, state_dir, scan_id, limits, name, path):
        self.detector = detector
        self.policy = policy
        self.target = target
        self.state_dir = state_dir
        self.scan_id = scan_id
        self.limits = limits
        self.name = name
        self.path = path
        self.file_items = []
        self.object_items = []
        self.findings = []
        self.evidence = {}
        self._dedupe = set()
        self._seq = {"F": 0, "O": 0, "X": 0}
        self.notes = []
        self.skipped_dirs = []
        self.manifest = []  # [{path, sha256, size, git_oid}]
        self.extra = {}
        self.git_info = None

    # ---------- findings ----------
    def add_finding(self, rule_id, severity, category, desc, path, message=None, raw="",
                    line=None, col=None, content_sha="", value_mask=None):
        raw = raw or ""
        fp = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:12] if raw else \
            hashlib.sha256((rule_id + "|" + str(path)).encode("utf-8")).hexdigest()[:12]
        key = (rule_id, str(path), line, fp)
        if key in self._dedupe:
            return
        self._dedupe.add(key)
        self.findings.append({
            "rule_id": rule_id, "severity": severity, "category": category, "desc": desc,
            "path": path, "line": line, "col": col, "message": message or desc,
            "value_mask": value_mask if value_mask is not None else (detectors.mask_value(raw) if raw else ""),
            "fingerprint": fp, "evidence_ref": None, "status": "open",
            "_raw": raw, "_content_sha256": content_sha or "",
        })

    def merge_detector_finding(self, f: dict):
        raw = f.pop("_raw", "")
        self.add_finding(f["rule_id"], f["severity"], f["category"], f.get("desc", ""), f["path"],
                         message=f.get("message"), raw=raw, line=f.get("line"), col=f.get("col"),
                         content_sha=f.get("_content_sha256", ""), value_mask=f.get("value_mask"))

    def scan_record_tree(self, r: dict, path_scan_root: bool = False):
        """递归扫描记录树里的文本与 hints（包含 root 本身及所有 children）。"""
        if r.get("text"):
            for f in self.detector.scan_text(r["text"], r["display"], content_sha=r.get("sha256", "")):
                self.merge_detector_finding(f)
        for h in r.get("hints", []) or []:
            raw = h.get("raw", "")
            self.add_finding(h["rule_id"], h["severity"], h.get("category", "S4"), h.get("desc", ""),
                             r["display"], message=h.get("message"), raw=raw,
                             content_sha=r.get("sha256", ""))
        if path_scan_root:
            for f in self.detector.scan_path_name(r["display"], content_sha=r.get("sha256", "")):
                self.merge_detector_finding(f)
        for c in r.get("children", []) or []:
            self.scan_record_tree(c, path_scan_root=False)

    # ---------- items ----------
    def new_id(self, layer: str) -> str:
        p = "F" if layer == "file" else "O"
        self._seq[p] += 1
        return "%s%04d" % (p, self._seq[p])

    def append_children_items(self, r: dict, parent_id: str):
        for c in r.get("children", []) or []:
            nid = self.new_id("object")
            st, why = rec_coverage(c)
            self.object_items.append({
                "id": nid, "layer": "object", "path": c["display"], "kind": c["kind"],
                "state": st, "reason": why, "size": c["size"], "sha256": c["sha256"],
                "parent": parent_id,
            })
            self.append_children_items(c, nid)

    def add_object_root(self, r: dict, layer_note: str = ""):
        nid = self.new_id("object")
        st, why = rec_coverage(r)
        item = {"id": nid, "layer": "object", "path": r["display"], "kind": r["kind"],
                "state": st, "reason": why, "size": r["size"], "sha256": r["sha256"], "parent": None}
        if layer_note:
            item["note"] = layer_note
        self.object_items.append(item)
        self.append_children_items(r, nid)
        return nid


def rec_coverage(r: dict):
    """记录子树聚合覆盖状态：自身 full 但后代存在未覆盖时返回该后代状态。"""
    state, reason = r.get("state", "failed"), r.get("reason", "")
    for c in r.get("children", []) or []:
        cs, cr = rec_coverage(c)
        if cs != "full" and state == "full":
            state, reason = cs, cr
    return state, reason


def _init_session(target, state_dir, policy, limits, name, path, behavior_enabled=True):
    terms, id_ok = load_identity(state_dir)
    det = detectors.Detector(SCRIPT_DIR, identity_terms=terms,
                             behavior_enabled=behavior_enabled and target == "skill-market")
    rdir = ru.rules_dir(SCRIPT_DIR)
    rules_hash = ru.rules_fingerprint([os.path.join(rdir, x) for x in (
        "secret_patterns.json", "placeholder_allowlist.json", "risky_behavior.json")])
    scan_id = dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
    sess = Session(det, policy, target, state_dir, scan_id, limits, name, path)
    sess.identity_configured = id_ok
    sess.identity_digest = identity_digest(terms)
    sess.rules_hash = rules_hash
    return sess


# --------------------------------------------------------------------------
# 目录模式
# --------------------------------------------------------------------------
def _walk_dir_files(path: str, policy: dict, session: Session, git_mode: bool = False, quiet: bool = False):
    """遍历目录：硬排除目录直接剪枝且不记录；策略禁止目录记录 finding 并剪枝。返回 [(rel, full)]。"""
    files = []
    root = os.path.abspath(path)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else ru.norm_rel(rel_dir)
        keep = []
        for d in sorted(dirnames):
            rel = (rel_dir + "/" + d) if rel_dir else d
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                files.append((rel, full, True))
                continue
            if git_mode and d == ".git":
                continue
            if ru.matches_any(rel + "/__probe__", ru.HARD_DENY_PATTERNS):
                if not quiet:
                    session.skipped_dirs.append(rel + "/")
                continue
            if ru.matches_any(rel + "/__probe__", policy.get("denied")):
                if not quiet:
                    session.add_finding("scope.denied", "P1", "S4", "命中策略禁止清单（目录）",
                                        rel + "/", message="命中策略禁止目录：" + rel + "/")
                continue
            keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = (rel_dir + "/" + fn) if rel_dir else fn
            files.append((rel, full, os.path.islink(full)))
    return files


def scan_dir(path: str, sess: Session, limits: dict):
    path = os.path.abspath(path)
    entries = _walk_dir_files(path, sess.policy, sess, git_mode=False)
    manifest = []
    for rel, full, is_link in entries:
        in_scope, rule, why = ru.classify_scope(rel, sess.policy)
        if not in_scope:
            sess.add_finding(rule, "P1", "S4", why, rel, message="范围外文件：" + rel + "（" + why + "）")
            if is_link:
                continue
            try:
                data = open(full, "rb").read()
                sha = ru.sha256_bytes(data)
            except Exception:
                continue
            # 范围外文件也扫描内容，便于把藏在 docs/data 里的密钥一并报出
            r = ex.extract_bytes(data, rel, limits=limits, file_path=full)
            sess.scan_record_tree(r, path_scan_root=True)
            continue
        if is_link:
            r = ex.rec(rel, "symlink", "unsupported", 0, "", reason="符号链接，未跟随（可能指向发布范围外）")
        else:
            try:
                data = open(full, "rb").read()
                r = ex.extract_bytes(data, rel, limits=limits, file_path=full)
            except Exception as e:
                r = ex.rec(rel, "file", "failed", 0, "", reason="读取/提取失败：%s" % e)
        st, rsn = rec_coverage(r)
        fid = sess.new_id("file")
        sess.file_items.append({
            "id": fid, "layer": "file", "path": rel, "kind": r["kind"], "state": st,
            "reason": rsn, "size": r["size"], "sha256": r["sha256"], "parent": None,
        })
        manifest.append({"path": rel, "sha256": r["sha256"], "size": r["size"]})
        sess.append_children_items(r, fid)
        sess.scan_record_tree(r, path_scan_root=True)
    manifest.sort(key=lambda x: x["path"])
    sess.manifest = manifest
    # 扫描后复核目录快照（TOCTOU）：只核对本就在发布清单里的文件
    manifest_paths = {m["path"] for m in manifest}
    after = []
    for rel, full, is_link in _walk_dir_files(path, sess.policy, sess, git_mode=False, quiet=True):
        if is_link or rel not in manifest_paths:
            continue
        try:
            data = open(full, "rb").read()
            after.append({"path": rel, "sha256": ru.sha256_bytes(data), "size": len(data)})
        except Exception:
            after.append({"path": rel, "sha256": "__unreadable__", "size": -1})
    after.sort(key=lambda x: x["path"])
    if after != manifest:
        sess.add_finding("snapshot.changed_during_scan", "P1", "S4", "扫描期间目录内容发生变化，结果作废请重扫",
                         path, message="扫描前后快照不一致（TOCTOU），请保持目录不变后重新扫描")
    sess.snapshot_hash = hashlib.sha256(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# Git 模式
# --------------------------------------------------------------------------
def parse_tree_names(data: bytes, hash_len: int):
    names = []
    i = 0
    n = len(data)
    while i < n:
        sp = data.find(b" ", i)
        if sp < 0:
            break
        nul = data.find(b"\x00", sp + 1)
        if nul < 0:
            break
        try:
            names.append(data[sp + 1:nul].decode("utf-8", "replace"))
        except Exception:
            pass
        i = nul + 1 + hash_len
    return names


def scan_git(path: str, sess: Session, limits: dict):
    path = os.path.abspath(path)
    try:
        repo = gitscan.GitRepo(path)
    except Exception as e:
        sess.add_finding("git.unavailable", "P1", "S4", "无法核验 Git 历史", path,
                         message="Git 历史无法核验（fail-closed）：%s" % e)
        sess.git_info = {"available": False, "error": str(e)}
        sess.snapshot_hash = ""
        return
    try:
        objs = repo.all_objects()
    except Exception as e:
        sess.add_finding("git.unavailable", "P1", "S4", "无法枚举 Git 对象", path,
                         message="无法枚举 Git 对象库（fail-closed）：%s" % e)
        sess.git_info = {"available": False, "error": str(e)}
        sess.snapshot_hash = ""
        return
    fp_before = repo.objects_fingerprint(objs)
    by_type = {}
    for _, t, _ in objs:
        by_type[t] = by_type.get(t, 0) + 1
    try:
        reachable = repo.reachable_oids()
    except Exception:
        reachable = set()
    unreachable = [o for o, _, _ in objs if reachable and o not in reachable]
    head = repo.head()
    head_entries = repo.head_tree_entries()
    head_map = {}
    for mode, typ, oid, p in head_entries:
        if typ == "blob":
            head_map.setdefault(oid, []).append(p)
    try:
        pathmap = repo.tree_paths_by_oid()
    except Exception:
        pathmap = {}

    # HEAD 范围判定 + submodule
    scope_cache = {}
    for mode, typ, oid, p in head_entries:
        in_scope, rule, why = ru.classify_scope(p, sess.policy)
        scope_cache[(oid, p)] = (in_scope, rule, why)
        if not in_scope:
            sess.add_finding(rule, "P1", "S4", why, p, message="范围外文件：" + p + "（" + why + "）")
        if typ == "commit":
            sess.add_finding("git.submodule", "P2", "S4", "子模块（gitlink）内容不在本仓库对象库",
                             p, message="子模块内容未扫描，需单独审查：" + p)
            fid = sess.new_id("file")
            sess.file_items.append({
                "id": fid, "layer": "file", "path": p, "kind": "git-submodule",
                "state": "unsupported", "reason": "子模块对象不在本仓库对象库，需单独扫描",
                "size": 0, "sha256": "", "parent": None, "out_of_scope": not in_scope,
            })
            sess.manifest.append({"path": p, "sha256": "", "size": 0, "git_oid": oid})
            continue

    obj_state = {}  # oid -> (state, reason)
    file_count = 0
    try:
        for oid, typ, size, data in repo.iter_contents(objs):
            if typ == "blob":
                if oid in head_map:
                    for p in head_map[oid]:
                        in_scope, _, _ = scope_cache.get((oid, p), (True, "", ""))
                        if data.startswith(b"version https://git-lfs.github.com/spec/v1"):
                            r = ex.rec(p, "lfs-pointer", "partial", size, ru.sha256_bytes(data), text=None,
                                       reason="Git LFS 指针：对象本体不在仓库对象库中，需单独扫描")
                        else:
                            try:
                                r = ex.extract_bytes(data, p, limits=limits)
                            except Exception as e:
                                r = ex.rec(p, "file", "failed", size, "", reason="提取失败：%s" % e)
                        st, rsn = rec_coverage(r)
                        fid = sess.new_id("file")
                        sess.file_items.append({
                            "id": fid, "layer": "file", "path": p, "kind": r["kind"], "state": st,
                            "reason": rsn, "size": size, "sha256": r["sha256"], "parent": None,
                            "git_oid": oid, "out_of_scope": not in_scope,
                        })
                        sess.append_children_items(r, fid)
                        sess.scan_record_tree(r, path_scan_root=True)
                        sess.manifest.append({"path": p, "sha256": r["sha256"], "size": size, "git_oid": oid})
                        obj_state[oid] = (st, rsn)
                        file_count += 1
                else:
                    disp = "git:blob/%s (%s)" % (oid[:10], pathmap.get(oid, "unreachable/dangling"))
                    if data.startswith(b"version https://git-lfs.github.com/spec/v1"):
                        r = ex.rec(disp, "lfs-pointer", "partial", size, ru.sha256_bytes(data),
                                   reason="Git LFS 指针：对象本体不在仓库对象库中")
                    else:
                        try:
                            ext_h = os.path.splitext(pathmap.get(oid, ""))[1] or None
                            r = ex.extract_bytes(data, disp, limits=limits, ext_hint=ext_h)
                        except Exception as e:
                            r = ex.rec(disp, "git-blob", "failed", size, "", reason="提取失败：%s" % e)
                    st, rsn = rec_coverage(r)
                    obj_state[oid] = (st, rsn)
                    # 根对象由下方“全部 Git 对象入账”统一记一条，这里只把派生对象入账
                    sess.append_children_items(r, None)
                    sess.scan_record_tree(r, path_scan_root=False)
            elif typ == "commit":
                text = data.decode("utf-8", "replace")
                for f in sess.detector.scan_text(text, "git:commit/" + oid[:10]):
                    sess.merge_detector_finding(f)
                obj_state[oid] = ("full", "")
            elif typ == "tag":
                text = data.decode("utf-8", "replace")
                for f in sess.detector.scan_text(text, "git:tag/" + oid[:10]):
                    sess.merge_detector_finding(f)
                obj_state[oid] = ("full", "")
            elif typ == "tree":
                names = parse_tree_names(data, repo.hash_len)
                target = "git:tree/" + oid[:10]
                for f in sess.detector.scan_text("\n".join(names), target):
                    sess.merge_detector_finding(f)
                obj_state[oid] = ("full", "")
            else:
                obj_state[oid] = ("partial", "未知 Git 对象类型：" + str(typ))
    except Exception as e:
        sess.add_finding("git.scan_failed", "P1", "S4", "Git 对象扫描中断", path,
                         message="Git 对象扫描中断（fail-closed）：%s" % e)

    # 所有 Git 对象入对象覆盖账本
    kind_map = {"blob": "git-blob", "tree": "git-tree", "commit": "git-commit", "tag": "git-tag"}
    for oid, typ, size in objs:
        st, rsn = obj_state.get(oid, ("failed", "对象未被扫描（扫描中断）"))
        if oid in head_map and any(p for p in head_map[oid]):
            pass  # 对应文件层已记账；对象层仍单独记一条对象覆盖
        oid_item = {
            "id": sess.new_id("object"), "layer": "object", "path": "git:%s/%s" % (typ, oid[:10]),
            "kind": kind_map.get(typ, typ), "state": st, "reason": rsn, "size": size,
            "sha256": "", "parent": None, "git_oid": oid,
        }
        sess.object_items.append(oid_item)

    # git 元信息（config/refs/reflog/stash/notes/remotes/shallow/alternates）
    try:
        for m in repo.meta_records():
            r = ex.rec(m["display"], m["kind"], m["state"], 0, "", text=m.get("text"),
                       reason=m.get("reason", ""), hints=m.get("hints"))
            sess.add_object_root(r, layer_note="git-meta")
            sess.scan_record_tree(r, path_scan_root=False)
    except Exception as e:
        sess.add_finding("git.meta_failed", "P1", "S4", "Git 元信息读取失败", path,
                         message="Git 元信息读取失败（fail-closed）：%s" % e)

    # 扫描前后对象库指纹（TOCTOU）
    try:
        objs_after = repo.all_objects()
        fp_after = repo.objects_fingerprint(objs_after)
    except Exception:
        fp_after = ""
    if fp_before != fp_after:
        sess.add_finding("snapshot.changed_during_scan", "P1", "S4", "扫描期间 Git 对象库发生变化，结果作废",
                         path, message="扫描前后 Git 对象库指纹不一致，请重新扫描")
    try:
        dirty = repo.run_text(["status", "--porcelain", "--untracked-files=no"], check=False).strip()
    except Exception:
        dirty = ""
    sess.manifest.sort(key=lambda x: x["path"])
    sess.snapshot_hash = hashlib.sha256(
        (json.dumps(sess.manifest, ensure_ascii=False, sort_keys=True) + "\n" + fp_before).encode("utf-8")
    ).hexdigest()
    sess.git_info = {
        "available": True, "head": head, "refs_count": len(repo.refs()),
        "objects_total": len(objs), "by_type": by_type,
        "unreachable_objects": len(unreachable),
        "unreachable_note": "不可达/悬空对象不会被普通 git push 传输，但仍在本机对象库中，可被显式推送或重新引用而复活；本工具照样全量扫描并计入覆盖账本，其文本命中会阻断，未覆盖（如无 OCR 的图片）同样阻断，建议确认后清理（如 git gc --prune=now）。",
        "object_fingerprint": fp_before,
        "shallow": os.path.isfile(os.path.join(repo.git_dir, "shallow")),
        "worktree_dirty_uncommitted": bool(dirty),
        "head_file_count": file_count,
        "git_version": _git_version(repo),
    }


def _git_version(repo):
    try:
        return repo.run_text(["--version"], check=False).strip()
    except Exception:
        return ""


# --------------------------------------------------------------------------
# 判定 / 报告组装
# --------------------------------------------------------------------------
def finalize_and_write(sess: Session, started: float) -> dict:
    # 证据编号：原始值绝不写进报告，只落 DPAPI 加密证据库
    ev_n = 0
    for fd in sess.findings:
        raw = fd.pop("_raw", "")
        csha = fd.pop("_content_sha256", "")
        fd["content_sha256"] = csha
        if raw:
            ev_n += 1
            ref = "ev-%04d" % ev_n
            fd["evidence_ref"] = ref
            sess.evidence[ref] = {"path": fd["path"], "rule_id": fd["rule_id"], "raw": raw,
                                  "fingerprint": fd["fingerprint"], "line": fd.get("line")}
    # 豁免
    exemptions = ru.load_exemptions(sess.state_dir)
    applied = []
    for fd in sess.findings:
        exm = ru.exemption_for(fd, exemptions)
        if exm:
            fd["status"] = "acknowledged"
            applied.append({"rule_id": fd["rule_id"], "path": fd["path"], "finding_id": fd.get("id"),
                            "reason": exm.get("reason"), "expires": exm.get("expires"),
                            "approver": exm.get("approver")})
    # 排序 + 编号
    sess.findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["path"], f.get("line") or 0, f["rule_id"]))
    for i, fd in enumerate(sess.findings, 1):
        fd["id"] = "F-%04d" % i

    counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "open_P0": 0, "open_P1": 0, "open_P2": 0}
    for fd in sess.findings:
        counts[fd["severity"]] = counts.get(fd["severity"], 0) + 1
        if fd["status"] == "open" and fd["severity"] in ("P0", "P1", "P2"):
            counts["open_" + fd["severity"]] += 1

    file_scope = [it for it in sess.file_items if not it.get("out_of_scope")]
    files_uncovered = [it for it in file_scope if it["state"] != "full"]
    objects_uncovered = [it for it in sess.object_items if it["state"] != "full"]
    files_total = len(file_scope)
    files_full = files_total - len(files_uncovered)
    objects_total = len(sess.object_items)
    objects_full = objects_total - len(objects_uncovered)
    fully_covered = (len(files_uncovered) == 0 and len(objects_uncovered) == 0)
    total_bytes = sum(it.get("size", 0) or 0 for it in file_scope)

    # 判定
    if counts["open_P0"] or counts["open_P1"]:
        verdict = "BLOCKED"
    elif not fully_covered and sess.target in EXTERNAL:
        verdict = "BLOCKED"
    elif counts["open_P2"]:
        verdict = "REVIEW_REQUIRED"
    elif not fully_covered:
        verdict = "REVIEW_REQUIRED"
    else:
        verdict = "PASS"

    def brief(items, limit=200):
        return [{"path": i["path"], "kind": i.get("kind"), "state": i["state"],
                 "reason": i.get("reason", "")} for i in items[:limit]]

    rep = {
        "schema_version": "1.0",
        "scanner_version": SCANNER_VERSION,
        "rules_hash": sess.rules_hash,
        "scan_id": sess.scan_id,
        "timestamp": dt.datetime.now().isoformat(timespec="seconds"),
        "duration_sec": round(time.time() - started, 2),
        "name": sess.name,
        "path": _redact_local_profile(sess.path),
        "target": sess.target,
        "policy": {
            "name": sess.policy.get("name"), "target": sess.policy.get("target"),
            "source": _redact_local_profile(sess.policy.get("_source", "builtin")),
            "allowed": sess.policy.get("allowed", []), "denied": sess.policy.get("denied", []),
            "default_action": sess.policy.get("default_action", "review"),
        },
        "identity_configured": bool(getattr(sess, "identity_configured", False)),
        "identity_digest": getattr(sess, "identity_digest", ""),
        "snapshot_hash": getattr(sess, "snapshot_hash", ""),
        "manifest": sess.manifest,
        "git": sess.git_info,
        "coverage": {
            "files": {"total": files_total, "full": files_full, "bytes_total": total_bytes,
                      "uncovered": brief(files_uncovered)},
            "objects": {"total": objects_total, "full": objects_full, "uncovered": brief(objects_uncovered)},
            "ratio_files": round(files_full / files_total, 4) if files_total else 1.0,
            "ratio_objects": round(objects_full / objects_total, 4) if objects_total else 1.0,
            "fully_covered": fully_covered,
        },
        "counts": counts,
        "verdict": verdict,
        "manual_approval_required": True,
        "findings": sess.findings,
        "exemptions_applied": applied,
        "skipped_dirs": sess.skipped_dirs,
        "residual_risks": rp.RESIDUAL_RISKS,
        "next_steps": _next_steps(verdict),
    }

    out_dir = os.path.join(sess.state_dir, "reports", sess.scan_id)
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(rep, f, ensure_ascii=False, indent=2)
    with open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8") as f:
        f.write(rp.render_markdown(rep))
    if sess.evidence:
        ev_path = os.path.join(sess.state_dir, "evidence", sess.scan_id + ".evd")
        ev_bytes = json.dumps(sess.evidence, ensure_ascii=False).encode("utf-8")
        try:
            dpapi.protect_file(ev_path, ev_bytes)
        except Exception as e:
            rep["evidence_store_error"] = str(e)
    rep["_out_dir"] = out_dir
    return rep


def _redact_local_profile(text: str) -> str:
    """报告中的本机主目录前缀替换为 %USERPROFILE%，避免报告副本二次泄露用户名。"""
    if not text:
        return text
    for key in ("USERPROFILE", "HOME"):
        v = os.environ.get(key, "")
        if not v:
            continue
        for cand in {v, v.replace("\\", "/"), v.replace("/", "\\")}:
            cand = cand.rstrip("\\/")
            if len(cand) >= 4:
                text = re.sub(re.escape(cand), "%USERPROFILE%", text, flags=re.IGNORECASE)
    return text


def _next_steps(verdict: str):
    if verdict == "PASS":
        return ["人工确认报告摘要与残余风险后，方可执行发布（PASS ≠ 发布授权）。",
                "发布前用 verify-snapshot 复核待发布内容与已审快照一致。"]
    if verdict == "REVIEW_REQUIRED":
        return ["逐条确认 P2 待确认项；确认后可转 P3 或按整改方案处理后重扫。",
                "如涉及未覆盖条目，请移除、启用 OCR/人工复核后再重扫。"]
    return ["按阻断项（P0/P1/未覆盖）逐条整改；不要直接发布。",
            "整改后重新扫描，直到得到 PASS 并由人工确认。"]


# --------------------------------------------------------------------------
# 子命令实现
# --------------------------------------------------------------------------
def cmd_scan(args):
    started = time.time()
    path = os.path.abspath(args.path)
    if not os.path.exists(path):
        print("错误：路径不存在：%s" % path, file=sys.stderr)
        return 3
    state_dir = os.path.abspath(args.state_dir or ru.default_state_dir())
    ru.ensure_state_dirs(state_dir)
    cfg = load_config(state_dir)
    limits = limits_from_config(cfg)
    target = args.target
    if target not in ru.TARGETS:
        print("错误：未知 target：%s（可选：%s）" % (target, ", ".join(ru.TARGETS)), file=sys.stderr)
        return 3
    name = args.name or os.path.basename(path.rstrip("\\/")) or "scan"
    policy = ru.resolve_policy(target, state_dir, args.policy, name)
    sess = _init_session(target, state_dir, policy, limits, name, path)
    git_mode = gitscan.is_git_repo(path)
    if git_mode:
        scan_git(path, sess, limits)
    else:
        scan_dir(path, sess, limits)
    rep = finalize_and_write(sess, started)
    out_dir = rep.pop("_out_dir")
    # 终端摘要（不输出敏感原值）
    print("[release-guard] 结论：%s（PASS ≠ 发布授权）" % rep["verdict"])
    print("  扫描编号：%s  去向：%s  策略：%s" % (rep["scan_id"], rep["target"], policy.get("name")))
    print("  覆盖：文件 %s/%s，对象 %s/%s，全量覆盖=%s" % (
        rep["coverage"]["files"]["full"], rep["coverage"]["files"]["total"],
        rep["coverage"]["objects"]["full"], rep["coverage"]["objects"]["total"],
        rep["coverage"]["fully_covered"]))
    c = rep["counts"]
    print("  发现：P0=%s P1=%s P2=%s P3=%s（未决 P0=%s P1=%s P2=%s）" % (
        c["P0"], c["P1"], c["P2"], c["P3"], c["open_P0"], c["open_P1"], c["open_P2"]))
    for fd in rep["findings"][:10]:
        star = "*" if fd["severity"] in ("P0", "P1") else " "
        loc = fd["path"] + ((":" + str(fd["line"])) if fd.get("line") else "")
        print("   %s [%s] %s  %s  %s" % (star, fd["severity"], fd["rule_id"], loc, fd["message"]))
    if len(rep["findings"]) > 10:
        print("   …… 其余 %d 条见报告" % (len(rep["findings"]) - 10))
    print("  报告：%s" % out_dir)
    print("  快照哈希：%s" % rep.get("snapshot_hash"))
    return {"PASS": 0, "BLOCKED": 1, "REVIEW_REQUIRED": 2}.get(rep["verdict"], 1)


def cmd_identity(args):
    state_dir = os.path.abspath(args.state_dir or ru.default_state_dir())
    ru.ensure_state_dirs(state_dir)
    path = os.path.join(state_dir, "identity.json.dpapi")
    if args.action == "set":
        data = ru.load_json(args.file)
        terms = [t for t in data.get("terms", []) if isinstance(t, dict) and str(t.get("value", "")).strip()]
        raw = json.dumps({"terms": [{"kind": str(t.get("kind") or "identity"), "value": str(t["value"]).strip()} for t in terms]},
                         ensure_ascii=False).encode("utf-8")
        dpapi.protect_file(path, raw)
        print("已写入加密身份词库：%s（%d 条）" % (path, len(terms)))
        for t in terms:
            print("  - %s: %s" % (t.get("kind", "identity"), detectors.mask_value(str(t["value"]))))
        return 0
    if not os.path.isfile(path):
        print("未配置身份词库（%s 不存在）" % path)
        return 0
    data = json.loads(dpapi.unprotect_file(path).decode("utf-8"))
    terms = data.get("terms", [])
    print("身份词库：%d 条（DPAPI 加密）" % len(terms))
    for t in terms:
        v = str(t.get("value", ""))
        print("  - %s: %s" % (t.get("kind", "identity"), v if args.raw else detectors.mask_value(v)))
    return 0


def cmd_evidence(args):
    state_dir = os.path.abspath(args.state_dir or ru.default_state_dir())
    ev_path = os.path.join(state_dir, "evidence", args.scan_id + ".evd")
    if not os.path.isfile(ev_path):
        print("未找到证据文件：%s" % ev_path, file=sys.stderr)
        return 3
    data = json.loads(dpapi.unprotect_file(ev_path).decode("utf-8"))
    if args.ref:
        if args.ref not in data:
            print("未找到证据编号：%s" % args.ref, file=sys.stderr)
            return 3
        print(json.dumps({args.ref: data[args.ref]}, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def cmd_exempt(args):
    state_dir = os.path.abspath(args.state_dir or ru.default_state_dir())
    ru.ensure_state_dirs(state_dir)
    path = os.path.join(state_dir, "exemptions.json")
    items = []
    if os.path.isfile(path):
        try:
            items = ru.load_json(path)
        except Exception:
            items = []
    if args.action == "add":
        if args.rule.startswith("secret.") and args.rule in ("secret.github_token", "secret.private_key_block"):
            print("错误：P0 凭据类规则不允许豁免", file=sys.stderr)
            return 3
        expires = (dt.date.today() + dt.timedelta(days=int(args.days))).isoformat()
        entry = {"rule_id": args.rule, "path": ru.norm_rel(args.path) if args.path else "",
                 "content_sha256": args.content_sha256 or "", "reason": args.reason,
                 "approver": args.approver or "local-user", "created": dt.date.today().isoformat(),
                 "expires": expires}
        items = [e for e in items if not (e.get("rule_id") == entry["rule_id"] and e.get("path") == entry["path"] and e.get("content_sha256") == entry["content_sha256"])]
        items.append(entry)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(items, f, ensure_ascii=False, indent=2)
        print("已添加豁免（到期 %s）：%s %s" % (expires, entry["rule_id"], entry["path"] or "(任意路径)"))
        return 0
    if args.action == "list":
        today = dt.date.today().isoformat()
        for e in items:
            mark = "过期" if e.get("expires") and e["expires"] < today else "有效"
            print("[%s] %s %s 到期=%s 原因=%s" % (mark, e.get("rule_id"), e.get("path") or "*", e.get("expires"), e.get("reason")))
        return 0
    return 0


def cmd_policy(args):
    state_dir = os.path.abspath(args.state_dir or ru.default_state_dir())
    ru.ensure_state_dirs(state_dir)
    path = os.path.abspath(args.path)
    files = []
    if gitscan.is_git_repo(path):
        try:
            repo = gitscan.GitRepo(path)
            files = [p for mode, typ, oid, p in repo.head_tree_entries() if typ == "blob"]
        except Exception as e:
            print("错误：%s" % e, file=sys.stderr)
            return 3
    else:
        dummy = Session(None, {}, args.target, state_dir, "tmp", {}, "tmp", path)
        try:
            for rel, full, is_link in _walk_dir_files(path, dummy.policy, dummy, git_mode=False):
                files.append(rel)
        except Exception:
            for dirpath, dirnames, filenames in os.walk(path):
                dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__", ".venv", "venv", "node_modules")]
                for fn in filenames:
                    files.append(ru.norm_rel(os.path.relpath(os.path.join(dirpath, fn), path)))
    name = args.name or os.path.basename(path.rstrip("\\/")) or "policy"
    denied = ["docs/**", "data/**", "local/**", "reports/**", "evidence/**", "tests/**", "**/real-*.png", "**/real-after-*.png"]
    if args.target in ("github-public", "github-private"):
        denied = ["docs/**", "data/**", "**/real-*.png", "**/real-after-*.png"]
    pol = {"name": name, "target": args.target, "allowed": sorted(set(files)), "denied": denied,
           "default_action": "review",
           "notes": "由 guard.py policy init 生成：允许清单按当前快照枚举；新增文件默认进入人工确认；变更需评审后重扫。"}
    out = args.out or os.path.join(state_dir, "policies", name + ".json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(pol, f, ensure_ascii=False, indent=2)
    print("已生成策略：%s（允许 %d 项，默认动作 review）" % (out, len(pol["allowed"])))
    return 0


def _load_report(state_dir: str, scan_id: str):
    p = os.path.join(state_dir, "reports", scan_id, "report.json")
    if not os.path.isfile(p):
        return None
    return ru.load_json(p)


def cmd_verify(args):
    state_dir = os.path.abspath(args.state_dir or ru.default_state_dir())
    rep = _load_report(state_dir, args.scan_id)
    if not rep:
        print("未找到报告：%s" % args.scan_id, file=sys.stderr)
        return 3
    path = os.path.abspath(args.path)
    old = {(m["path"]): (m.get("sha256", ""), m.get("git_oid", "")) for m in rep.get("manifest", [])}
    diffs = []
    if rep.get("git") and rep["git"].get("available"):
        repo = gitscan.GitRepo(path)
        cur_entries = repo.head_tree_entries()
        cur = {}
        for mode, typ, oid, p in cur_entries:
            if typ == "blob" and (oid, p) in cur or typ == "commit":
                pass
            if typ in ("blob", "commit"):
                cur[p] = ("", oid)
        for p, (_, oid) in old.items():
            if p not in cur:
                diffs.append("缺少：" + p)
            elif oid and cur[p][1] != oid:
                diffs.append("已变更：" + p)
        for p in cur:
            if p not in old:
                diffs.append("新增：" + p)
    else:
        cur = {}
        root = path
        policy = rep.get("policy", {})
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            rel_dir = os.path.relpath(dirpath, root)
            rel_dir = "" if rel_dir == "." else ru.norm_rel(rel_dir)
            dirnames[:] = [d for d in dirnames if not ru.matches_any(((rel_dir + "/" if rel_dir else "") + d) + "/__probe__", ru.HARD_DENY_PATTERNS)]
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                if os.path.islink(full):
                    continue
                rel = (rel_dir + "/" + fn) if rel_dir else fn
                if (rel in old) or (not ru.matches_any(rel, policy.get("denied", []))):
                    if rel in old:
                        try:
                            cur[rel] = (ru.sha256_file(full), "")
                        except Exception:
                            pass
        for p, (sha, _) in old.items():
            if p not in cur:
                diffs.append("缺少：" + p)
            elif sha and cur[p][0] != sha:
                diffs.append("已变更：" + p)
        for p in cur:
            if p not in old:
                diffs.append("新增：" + p)
    if diffs:
        print("快照不一致（%d 处差异），请重新扫描：" % len(diffs))
        for d in diffs[:20]:
            print("  -", d)
        return 4
    print("快照一致：当前内容与已审快照一致（scan=%s snapshot=%s）" % (args.scan_id, rep.get("snapshot_hash")))
    return 0


def cmd_purge(args):
    state_dir = os.path.abspath(args.state_dir or ru.default_state_dir())
    cfg = load_config(state_dir)
    days = args.days if args.days is not None else int(cfg.get("retention_days", 30))
    cutoff = time.time() - days * 86400
    removed = 0
    for sub, recursive in (("reports", True), ("evidence", False)):
        base = os.path.join(state_dir, sub)
        if not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            p = os.path.join(base, name)
            try:
                if os.path.getmtime(p) < cutoff:
                    if os.path.isdir(p):
                        import shutil
                        shutil.rmtree(p, ignore_errors=True)
                    else:
                        os.remove(p)
                    removed += 1
            except Exception:
                pass
    print("已清理超过 %d 天的报告/证据：%d 项" % (days, removed))
    return 0


def cmd_version(_args):
    rdir = ru.rules_dir(SCRIPT_DIR)
    rh = ru.rules_fingerprint([os.path.join(rdir, x) for x in (
        "secret_patterns.json", "placeholder_allowlist.json", "risky_behavior.json")])
    print("release-guard %s (rules %s)" % (SCANNER_VERSION, rh))
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(prog="release-guard", description="发布前全量安全审查")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="扫描待发布内容")
    s.add_argument("path")
    s.add_argument("--target", default="send", choices=ru.TARGETS,
                   help="发布去向（决定范围策略与阻断阈值），默认 send")
    s.add_argument("--policy", help="显式策略 JSON 文件")
    s.add_argument("--name", help="策略/报告名称（默认取目录名）")
    s.add_argument("--state-dir", help="本地私有状态目录（默认 RELEASE_GUARD_HOME 或 LOCALAPPDATA/ReleaseGuard）")
    s.set_defaults(func=cmd_scan)

    i = sub.add_parser("identity", help="身份词库管理（DPAPI 加密）")
    i.add_argument("action", choices=["set", "show"])
    i.add_argument("--file", help="identity set 用的 JSON：{\"terms\":[{\"kind\":\"username\",\"value\":\"...\"}]}")
    i.add_argument("--raw", action="store_true", help="show 时显示原值")
    i.add_argument("--state-dir")
    i.set_defaults(func=cmd_identity)

    e = sub.add_parser("evidence", help="查看 DPAPI 加密证据库")
    e.add_argument("scan_id")
    e.add_argument("ref", nargs="?")
    e.add_argument("--state-dir")
    e.set_defaults(func=cmd_evidence)

    x = sub.add_parser("exempt", help="豁免（P0 不可豁免，绑定规则/路径/哈希/期限）")
    x.add_argument("action", choices=["add", "list"])
    x.add_argument("--rule")
    x.add_argument("--path")
    x.add_argument("--content-sha256")
    x.add_argument("--reason", default="")
    x.add_argument("--approver", default="")
    x.add_argument("--days", type=int, default=90)
    x.add_argument("--state-dir")
    x.set_defaults(func=cmd_exempt)

    pol = sub.add_parser("policy", help="范围策略")
    pol.add_argument("action", choices=["init"])
    pol.add_argument("path")
    pol.add_argument("--name")
    pol.add_argument("--target", default="github-public", choices=ru.TARGETS)
    pol.add_argument("--out")
    pol.add_argument("--state-dir")
    pol.set_defaults(func=cmd_policy)

    v = sub.add_parser("verify-snapshot", help="核对当前内容与已审快照是否一致")
    v.add_argument("scan_id")
    v.add_argument("path")
    v.add_argument("--state-dir")
    v.set_defaults(func=cmd_verify)

    pu = sub.add_parser("purge", help="按保留期清理本地报告与证据")
    pu.add_argument("--days", type=int)
    pu.add_argument("--state-dir")
    pu.set_defaults(func=cmd_purge)

    ver = sub.add_parser("version", help="版本与规则指纹")
    ver.set_defaults(func=cmd_version)
    return p


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    p = build_parser()
    args = p.parse_args(argv)
    if not getattr(args, "func", None):
        p.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())