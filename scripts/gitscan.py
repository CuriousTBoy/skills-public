#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Git 仓库只读扫描支持：全对象库枚举（含不可达对象）+ refs/reflog/stash/notes/tag/LFS。

所有 git 调用均为只读（GIT_OPTIONAL_LOCKS=0），不会修改被扫仓库。
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess

GIT_ENV_EXTRA = {"GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}


class GitError(RuntimeError):
    pass


def find_git() -> str | None:
    cand = os.environ.get("RELEASE_GUARD_GIT")
    if cand and os.path.isfile(cand):
        return cand
    found = shutil.which("git")
    if found:
        return found
    for c in (r"C:\Program Files\Git\cmd\git.exe", "/usr/bin/git", "/usr/local/bin/git"):
        if os.path.isfile(c):
            return c
    return None


def is_git_repo(path: str) -> bool:
    if os.path.isfile(os.path.join(path, ".git")) or os.path.isdir(os.path.join(path, ".git")):
        return True
    if os.path.isfile(os.path.join(path, "HEAD")) and os.path.isdir(os.path.join(path, "objects")):
        return True
    return False


class GitRepo:
    def __init__(self, path: str):
        self.path = os.path.abspath(path)
        self.git = find_git()
        if not self.git:
            raise GitError("未找到 git 可执行文件；无法核验 Git 历史（可用 RELEASE_GUARD_GIT 指定路径）")
        self.env = dict(os.environ)
        self.env.update(GIT_ENV_EXTRA)
        self.git_dir = self.run_text(["rev-parse", "--absolute-git-dir"]).strip()
        fmt = "sha1"
        try:
            fmt = self.run_text(["rev-parse", "--show-object-format"]).strip() or "sha1"
        except GitError:
            pass
        self.hash_len = 32 if fmt == "sha256" else 20
        self.is_bare = False
        try:
            self.is_bare = self.run_text(["rev-parse", "--is-bare-repository"]).strip() == "true"
        except GitError:
            pass

    # ---------- 基础执行 ----------
    def run_bytes(self, args, check=True):
        p = subprocess.run([self.git, "-C", self.path] + args, capture_output=True, env=self.env)
        if check and p.returncode != 0:
            raise GitError("git %s 失败：%s" % (" ".join(args), p.stderr.decode("utf-8", "replace")[:300]))
        return p.stdout

    def run_text(self, args, check=True):
        return self.run_bytes(args, check=check).decode("utf-8", "replace")

    # ---------- refs / HEAD / HEAD tree ----------
    def refs(self):
        out = self.run_text(["for-each-ref", "--format=%(refname)\t%(objectname)\t%(objecttype)"])
        refs = []
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 3:
                refs.append({"name": parts[0], "oid": parts[1], "type": parts[2]})
        return refs

    def head(self):
        try:
            return self.run_text(["rev-parse", "--verify", "HEAD"]).strip()
        except GitError:
            return None

    def head_tree_entries(self):
        """返回 HEAD 树里的全部条目 [(mode, type, oid, path)]（含 submodule gitlink）。"""
        if not self.head():
            return []
        raw = self.run_bytes(["ls-tree", "-r", "-z", "HEAD"])
        out = []
        for chunk in raw.split(b"\x00"):
            if not chunk or b"\t" not in chunk:
                continue
            meta, path_b = chunk.split(b"\t", 1)
            parts = meta.decode("ascii", "replace").split(" ")
            if len(parts) >= 3:
                out.append((parts[0], parts[1], parts[2], path_b.decode("utf-8", "replace")))
        return out

    def tree_paths_by_oid(self):
        """所有 ref 可达树里 oid -> 首个路径（用于给历史 blob 一个可读路径名）。"""
        mapping = {}
        revs = [r["oid"] for r in self.refs()]
        h = self.head()
        if h:
            revs.append(h)
        for rev in revs:
            raw = self.run_bytes(["ls-tree", "-r", "-z", rev], check=False)
            for chunk in raw.split(b"\x00"):
                if not chunk or b"\t" not in chunk:
                    continue
                meta, path_b = chunk.split(b"\t", 1)
                parts = meta.decode("ascii", "replace").split(" ")
                if len(parts) >= 3:
                    mapping.setdefault(parts[2], path_b.decode("utf-8", "replace"))
        return mapping

    # ---------- 全对象库 ----------
    def all_objects(self):
        """返回 [(oid, type, size)]；包含不可达/悬空对象（只要还在对象库里）。"""
        out = self.run_text(["cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype) %(objectsize)"])
        objs = []
        for line in out.splitlines():
            parts = line.split(" ")
            if len(parts) == 3:
                objs.append((parts[0], parts[1], int(parts[2])))
        return objs

    def reachable_oids(self):
        revs = [r["oid"] for r in self.refs()]
        h = self.head()
        if h:
            revs.append(h)
        if not revs:
            return set()
        out = self.run_text(["rev-list", "--objects"] + revs, check=False)
        return {line.split(" ")[0] for line in out.splitlines() if line}

    def objects_fingerprint(self, objs=None):
        objs = objs if objs is not None else self.all_objects()
        text = "\n".join("%s %s %s" % o for o in sorted(objs))
        refs = "\n".join("%s %s" % (r["name"], r["oid"]) for r in self.refs())
        return hashlib.sha256((text + "\n" + refs).encode()).hexdigest()

    def iter_contents(self, objs):
        """流式读取每个对象内容：yield (oid, type, size, bytes)。"""
        if not objs:
            return
        proc = subprocess.Popen([self.git, "-C", self.path, "cat-file", "--batch"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=self.env)
        try:
            for oid, typ, size in objs:
                proc.stdin.write((oid + "\n").encode())
                proc.stdin.flush()
                header = proc.stdout.readline()
                if not header:
                    break
                hp = header.decode("ascii", "replace").split()
                if len(hp) < 2 or hp[1] == "missing":
                    continue
                length = int(hp[2])
                data = proc.stdout.read(length)
                proc.stdout.read(1)  # trailing newline
                yield oid, typ, length, data
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass
            proc.wait()

    # ---------- 元信息条目 ----------
    def meta_records(self):
        """返回需要扫描的 git 元信息 dict 列表。"""
        recs = []
        cfg = os.path.join(self.git_dir, "config")
        if os.path.isfile(cfg):
            try:
                with open(cfg, "r", encoding="utf-8", errors="replace") as f:
                    recs.append({"display": "git:.git/config", "kind": "git-meta", "state": "full",
                                 "reason": "", "text": f.read(), "hints": []})
            except Exception as e:
                recs.append({"display": "git:.git/config", "kind": "git-meta", "state": "failed",
                             "reason": "无法读取 .git/config：%s" % e, "text": None, "hints": []})
        parts = []

        def add(title, args):
            try:
                out = self.run_text(args, check=False).strip()
                if out:
                    parts.append("## %s\n%s" % (title, out))
            except Exception:
                pass

        add("refs", ["for-each-ref", "--format=%(refname) %(objectname) %(objecttype)"])
        add("reflog", ["reflog", "show", "--all", "--date=iso", "--format=%H %gd %gs"])
        add("stash", ["stash", "list", "--format=%H %gd %gs"])
        add("notes", ["notes", "list"])
        add("remotes", ["remote", "-v"])
        recs.append({"display": "git:refs+reflog+stash+notes+remotes", "kind": "git-meta", "state": "full",
                     "reason": "", "text": "\n".join(parts) or None, "hints": []})

        # 浅克隆 / alternates —— 历史可能不完整
        if os.path.isfile(os.path.join(self.git_dir, "shallow")):
            recs.append({"display": "git:.git/shallow", "kind": "git-meta", "state": "partial",
                         "reason": "浅克隆（shallow clone）：历史不完整，无法核验被截断的旧提交", "text": None,
                         "hints": []})
        alt = os.path.join(self.git_dir, "objects", "info", "alternates")
        if os.path.isfile(alt):
            recs.append({"display": "git:.git/objects/info/alternates", "kind": "git-meta", "state": "partial",
                         "reason": "对象库使用 alternates，部分对象不在本仓库目录内", "text": None, "hints": []})
        return recs