#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""内容提取：文本 / 压缩包 / OOXML / PDF / 图片 / 音视频 / 二进制 / HTML data URI。

原则：提取失败或无法完整提取时必须显式标记 state（不静默当作 full），由上层判定未覆盖。
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
import zlib

TEXT_EXT = {
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".css", ".scss", ".less",
    ".html", ".htm", ".xml", ".json", ".jsonl", ".md", ".markdown", ".txt", ".yml", ".yaml",
    ".toml", ".ini", ".cfg", ".conf", ".sh", ".bash", ".zsh", ".bat", ".cmd", ".ps1", ".sql",
    ".csv", ".tsv", ".java", ".kt", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cs", ".rb",
    ".php", ".vue", ".svelte", ".svg", ".gitignore", ".gitattributes", ".editorconfig",
    ".dockerignore", ".lock", ".map", ".env",
}
OOXML_EXT = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}
ZIP_EXT = {".zip", ".jar", ".war", ".whl", ".egg", ".apk", ".epub", ".odt", ".ods", ".odp", ".skill"}
TAR_EXT = {".tar", ".tgz", ".tbz2", ".txz"}
GZ_EXT = {".gz"}
SEVEN_EXT = {".7z", ".rar"}
PDF_EXT = {".pdf"}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".tif", ".tiff"}
VIDEO_EXT = {".mp4", ".mov", ".avi", ".mkv", ".webm", ".flv", ".wmv", ".m4v"}
AUDIO_EXT = {".mp3", ".wav", ".flac", ".aac", ".m4a", ".ogg", ".wma"}
SQLITE_EXT = {".sqlite", ".sqlite3", ".db"}

STATUSES = ("full", "partial", "unsupported", "failed", "denied", "skipped_by_timeout", "skipped_by_limit")

DEFAULT_LIMITS = {
    "max_file_bytes": 20 * 1024 * 1024,
    "archive_max_depth": 4,
    "archive_max_entries": 2000,
    "archive_max_total": 200 * 1024 * 1024,
    "archive_max_single": 50 * 1024 * 1024,
}

_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16LE_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rec(display, kind, state, size, sha, text=None, reason="", children=None, hints=None, ocr=None):
    return {
        "display": display, "kind": kind, "state": state, "reason": reason,
        "size": size, "sha256": sha, "text": text, "children": children or [],
        "hints": hints or [], "ocr": ocr,
    }


def _hint(rule_id, severity, category, desc, message=None, raw=""):
    return {"rule_id": rule_id, "severity": severity, "category": category,
            "desc": desc, "message": message or desc, "raw": raw}


def extract_strings(data: bytes, limit: int = 20000) -> str:
    parts = [m.group(0).decode("ascii", "replace") for m in _PRINTABLE_RUN.finditer(data[:2_000_000])]
    for m in _UTF16LE_RUN.finditer(data[:2_000_000]):
        try:
            parts.append(m.group(0).decode("utf-16le", "replace"))
        except Exception:
            pass
    return "\n".join(parts[:limit])


def _decode_text(data: bytes):
    """尝试严格解码；返回 (text, encoding) 或 (None, reason)。"""
    if len(data) == 0:
        return "", "utf-8"
    sample = data[:8192]
    if sample.count(b"\x00") > len(sample) * 0.15 and not (data[:2] in (b"\xff\xfe", b"\xfe\xff")):
        return None, "疑似二进制（含 NUL 字节）"
    for enc in ("utf-8-sig", "utf-16", "gb18030"):
        try:
            return data.decode(enc), enc
        except Exception:
            continue
    return None, "无法按 utf-8/utf-16/gb18030 解码"


def _ext(fn: str) -> str:
    return os.path.splitext(fn)[1].lower()


def _check_member_name(name: str):
    """检查压缩包条目路径是否可疑（穿越/绝对路径/盘符）。返回问题描述或空串。"""
    n = name.replace("\\", "/")
    if n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        return "压缩包条目为绝对路径"
    if any(part == ".." for part in n.split("/")):
        return "压缩包条目含 .. 路径穿越"
    return ""


def _aggregate_children_state(children):
    if not children:
        return "full"
    bad = [c for c in children if c["state"] != "full"]
    if not bad:
        return "full"
    return bad[0]["state"] if len(bad) == len(children) else "partial"


def extract_bytes(data: bytes, display: str, depth: int = 0, limits: dict | None = None,
                  ext_hint: str | None = None, file_path: str | None = None) -> dict:
    """提取一个字节串对应的内容；返回记录树（含 children）。"""
    lim = dict(DEFAULT_LIMITS)
    if limits:
        lim.update(limits)
    size = len(data)
    sha = _sha(data)
    ext = (ext_hint or _ext(display)).lower()
    base = display.split("!")[-1].split("/")[-1]
    mime_ext = _ext(base)

    # 超过单文件上限：截断扫描并标 partial
    if size > lim["max_file_bytes"]:
        head = data[: lim["max_file_bytes"]]
        sub = extract_bytes(head, display, depth, limits, ext_hint=ext)
        sub["display"] = display
        sub["state"] = "partial"
        sub["reason"] = "文件超过大小上限（%d > %d），仅扫描前 %d 字节" % (size, lim["max_file_bytes"], len(head))
        sub["size"] = size
        sub["sha256"] = sha
        return sub

    # OOXML
    if ext in OOXML_EXT or (mime_ext in OOXML_EXT and zipfile.is_zipfile(io.BytesIO(data))):
        return _extract_ooxml(data, display, depth, lim)

    # 压缩包（按扩展名或魔数）
    if ext in TAR_EXT or (ext in GZ_EXT and data[:2] == b"\x1f\x8b"):
        try:
            tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
            tf.close()
            return _extract_tar(data, display, depth, lim)
        except Exception:
            if ext in GZ_EXT:
                try:
                    inner = gzip.decompress(data)
                    child = extract_bytes(inner, display + "!gunzip", depth + 1, lim)
                    return rec(display, "archive", "full", size, sha, children=[child])
                except Exception as e:
                    return rec(display, "archive", "failed", size, sha, reason="gzip 解压失败：%s" % e)
            return rec(display, "archive", "failed", size, sha, reason="tar 压缩包损坏或格式不符")
    if ext in ZIP_EXT or data[:4] == b"PK\x03\x04":
        if zipfile.is_zipfile(io.BytesIO(data)):
            return _extract_zip(data, display, depth, lim)
        if ext in ZIP_EXT:
            return rec(display, "archive", "failed", size, sha, reason="压缩包损坏或格式不符")

    if ext in SEVEN_EXT:
        exe = shutil.which("7z") or shutil.which("7za") or shutil.which("7zz")
        if not exe:
            return rec(display, "archive", "unsupported", size, sha, reason="缺少 7z/rar 解析器，无法扫描该压缩包")
        return rec(display, "archive", "unsupported", size, sha, reason="7z/rar 自动解包未启用，请人工解包后重扫")

    # PDF
    if ext in PDF_EXT:
        return _extract_pdf(data, display, size, sha)

    # 图片
    if ext in IMAGE_EXT:
        return _extract_image(data, display, size, sha, lim, file_path)

    # 视频/音频
    if ext in VIDEO_EXT or ext in AUDIO_EXT:
        strings = extract_strings(data)
        hints = [_hint("media.needs_review", "P2", "S5", "音视频未做逐帧/语音识别，需人工复核")] if False else []
        return rec(display, "video" if ext in VIDEO_EXT else "audio", "unsupported", size, sha,
                   text=strings or None,
                   reason="音视频未做 OCR/ASR（未配置云端适配器），无法确认画面/语音是否含敏感信息",
                   hints=hints)

    # SQLite / 二进制库
    if ext in SQLITE_EXT or data[:16].startswith(b"SQLite format 3\x00"):
        strings = extract_strings(data)
        return rec(display, "sqlite", "partial", size, sha, text=strings or None,
                   reason="SQLite 数据库仅提取可打印字符串，未逐表逐行解析")

    # 纯文本
    if ext in TEXT_EXT or ext == "":
        text, why = _decode_text(data)
        if text is not None:
            r = rec(display, "text", "full", size, sha, text=text)
            # HTML data URI 解码
            if ext in (".html", ".htm", ".svg", ".xml") or "base64," in (text or "")[:5_000_000]:
                r["children"] = _html_data_uri_children(text, display, depth, lim)
            return r
        if ext in TEXT_EXT:
            strings = extract_strings(data)
            return rec(display, "binary", "partial", size, sha, text=strings or None,
                       reason="按文本读取失败（%s），仅提取可打印字符串" % why)
    else:
        # 未知扩展名：先尝试当文本
        text, why = _decode_text(data)
        if text is not None and re.search(r"[\w\u4e00-\u9fff]", text[:2000] or "x"):
            return rec(display, "text", "full", size, sha, text=text)

    # 其余按二进制处理
    strings = extract_strings(data)
    return rec(display, "binary", "partial", size, sha, text=strings or None,
               reason="二进制/未知格式仅提取可打印字符串，无法确认是否含隐藏内容")


def _extract_zip(data: bytes, display: str, depth: int, lim: dict) -> dict:
    size, sha = len(data), _sha(data)
    if depth >= lim["archive_max_depth"]:
        return rec(display, "archive", "skipped_by_limit", size, sha, reason="压缩包嵌套超过最大深度 %d" % lim["archive_max_depth"])
    children = []
    total_uncompressed = 0
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception as e:
        return rec(display, "archive", "failed", size, sha, reason="zip 解析失败：%s" % e)
    with zf:
        infos = zf.infolist()
        seen_names = set()
        for info in infos:
            name = info.filename
            if info.is_dir():
                continue
            bad = _check_member_name(name)
            child_disp = display + "!" + name
            if bad:
                children.append(rec(child_disp, "archive-entry", "denied", info.file_size, "", reason=bad,
                                    hints=[_hint("archive.path_traversal", "P1", "S4", "压缩包条目路径可疑：" + bad)]))
                continue
            if info.flag_bits & 0x1:
                children.append(rec(child_disp, "archive-entry", "unsupported", info.file_size, "", reason="加密条目，无法扫描"))
                continue
            if name in seen_names:
                children.append(rec(child_disp, "archive-entry", "denied", info.file_size, "", reason="压缩包内重复条目名",
                                    hints=[_hint("archive.duplicate_entry", "P2", "S4", "压缩包内存在重复条目名")]))
            seen_names.add(name)
            if len(children) >= lim["archive_max_entries"]:
                children.append(rec(display + "!(limit)", "archive-entry", "skipped_by_limit", 0, "",
                                    reason="压缩包条目数超过上限 %d" % lim["archive_max_entries"]))
                break
            if info.file_size > lim["archive_max_single"]:
                children.append(rec(child_disp, "archive-entry", "skipped_by_limit", info.file_size, "",
                                    reason="压缩包内单文件超过上限 %d 字节" % lim["archive_max_single"]))
                continue
            total_uncompressed += info.file_size
            if total_uncompressed > lim["archive_max_total"]:
                children.append(rec(display + "!(limit)", "archive-entry", "skipped_by_limit", 0, "",
                                    reason="压缩包解压总量超过上限 %d 字节" % lim["archive_max_total"]))
                break
            try:
                raw = zf.read(info)
            except Exception as e:
                children.append(rec(child_disp, "archive-entry", "failed", info.file_size, "", reason="读取条目失败：%s" % e))
                continue
            sub = extract_bytes(raw, child_disp, depth + 1, lim)
            children.append(sub)
    return rec(display, "archive", "full", size, sha, children=children)


def _extract_tar(data: bytes, display: str, depth: int, lim: dict) -> dict:
    size, sha = len(data), _sha(data)
    if depth >= lim["archive_max_depth"]:
        return rec(display, "archive", "skipped_by_limit", size, sha, reason="压缩包嵌套超过最大深度 %d" % lim["archive_max_depth"])
    children = []
    total = 0
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except Exception as e:
        return rec(display, "archive", "failed", size, sha, reason="tar 解析失败：%s" % e)
    with tf:
        for m in tf.getmembers():
            if not m.isfile() and not m.issym() and not m.islnk():
                continue
            child_disp = display + "!" + m.name
            bad = _check_member_name(m.name)
            if bad:
                children.append(rec(child_disp, "archive-entry", "denied", m.size, "", reason=bad,
                                    hints=[_hint("archive.path_traversal", "P1", "S4", "压缩包条目路径可疑：" + bad)]))
                continue
            if m.issym() or m.islnk():
                children.append(rec(child_disp, "archive-entry", "unsupported", m.size, "", reason="压缩包内符号链接/硬链接"))
                continue
            if len(children) >= lim["archive_max_entries"] or m.size > lim["archive_max_single"]:
                children.append(rec(display + "!(limit)", "archive-entry", "skipped_by_limit", m.size, "",
                                    reason="超出压缩包条目数/单文件上限"))
                continue
            total += m.size
            if total > lim["archive_max_total"]:
                children.append(rec(display + "!(limit)", "archive-entry", "skipped_by_limit", 0, "",
                                    reason="压缩包解压总量超过上限"))
                break
            try:
                f = tf.extractfile(m)
                raw = f.read() if f else b""
            except Exception as e:
                children.append(rec(child_disp, "archive-entry", "failed", m.size, "", reason="读取条目失败：%s" % e))
                continue
            children.append(extract_bytes(raw, child_disp, depth + 1, lim))
    return rec(display, "archive", "full", size, sha, children=children)


def _extract_ooxml(data: bytes, display: str, depth: int, lim: dict) -> dict:
    size, sha = len(data), _sha(data)
    if depth >= lim["archive_max_depth"]:
        return rec(display, "ooxml", "skipped_by_limit", size, sha, reason="OOXML 嵌套超过最大深度")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception as e:
        return rec(display, "ooxml", "failed", size, sha, reason="OOXML 解析失败：%s" % e)
    children, hints = [], []
    with zf:
        names = zf.namelist()
        for n in names:
            if n.endswith("/"):
                continue
            child_disp = display + "!" + n
            if n.lower().endswith("vbaproject.bin"):
                hints.append(_hint("ooxml.macro", "P1", "S7", "Office 文档内包含 VBA 宏"))
                children.append(rec(child_disp, "binary", "unsupported", zf.getinfo(n).file_size, "",
                                    reason="VBA 宏未执行/未反编译，需人工确认"))
                continue
            try:
                raw = zf.read(n)
            except Exception as e:
                children.append(rec(child_disp, "ooxml-part", "failed", 0, "", reason="读取部件失败：%s" % e))
                continue
            if n.lower().endswith((".xml", ".rels")):
                sub = extract_bytes(raw, child_disp, depth + 1, lim, ext_hint=".xml")
                if n.lower().endswith(".rels") and b'TargetMode="External"' in raw:
                    hints.append(_hint("ooxml.external_link", "P2", "S7", "Office 文档含外部链接关系"))
            else:
                sub = extract_bytes(raw, child_disp, depth + 1, lim)
            children.append(sub)
    return rec(display, "ooxml", "full", size, sha, children=children, hints=hints)


def _extract_pdf(data: bytes, display: str, size: int, sha: str) -> dict:
    hints = []
    if b"/EmbeddedFile" in data:
        hints.append(_hint("pdf.embedded_file", "P1", "S4", "PDF 内嵌附件（未提取，需人工确认）"))
    if b"/JavaScript" in data or b"/JS" in data:
        hints.append(_hint("pdf.javascript", "P1", "S7", "PDF 内含 JavaScript"))
    if b"/OpenAction" in data or b"/AA" in data:
        hints.append(_hint("pdf.open_action", "P2", "S7", "PDF 含自动动作（OpenAction/AA）"))
    if b"/Annots" in data:
        hints.append(_hint("pdf.annots", "P2", "S4", "PDF 含注释/批注（未完整解析）"))
    text = None
    state = "partial"
    reason = "PDF 仅提取可打印字符串与部分文本，未完整解析（需人工/OCR 复核）"
    try:
        import pypdf  # type: ignore
        reader = pypdf.PdfReader(io.BytesIO(data))
        pages = [pg.extract_text() or "" for pg in reader.pages]
        meta = " ".join(str(v) for v in (reader.metadata or {}).values())
        text = "\n".join(pages) + "\n" + meta
        state = "full"
        reason = ""
    except Exception:
        try:
            import pdfplumber  # type: ignore
            with pdfplumber.open(io.BytesIO(data)) as pdf:
                text = "\n".join((p.extract_text() or "") for p in pdf.pages)
            if not (text or "").strip():
                state, reason = "partial", "PDF 未提取到文本层（可能为扫描件，需 OCR/人工复核）"
            else:
                state, reason = "full", ""
        except Exception:
            text = extract_strings(data)
    return rec(display, "pdf", state, size, sha, text=text or None, reason=reason, hints=hints)


def _extract_image(data: bytes, display: str, size: int, sha: str, lim: dict, file_path: str | None) -> dict:
    hints = []
    md_parts = []
    # PNG 文本块
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        pos = 8
        while pos + 8 <= len(data):
            try:
                ln = int.from_bytes(data[pos:pos + 4], "big")
                ctype = data[pos + 4:pos + 8]
                chunk = data[pos + 8:pos + 8 + ln]
            except Exception:
                break
            if ctype == b"tEXt" and b"\x00" in chunk:
                k, v = chunk.split(b"\x00", 1)
                md_parts.append(v.decode("latin-1", "replace"))
            elif ctype == b"iTXt":
                md_parts.append(chunk.decode("utf-8", "replace"))
            elif ctype == b"zTXt":
                try:
                    md_parts.append(zlib.decompress(chunk.split(b"\x00", 1)[1][1:]).decode("latin-1", "replace"))
                except Exception:
                    pass
            elif ctype == b"eXIf":
                hints.append(_hint("media.exif", "P2", "S5", "图片含 EXIF 元数据"))
            elif ctype == b"IEND":
                break
            pos += 12 + ln
    else:
        raw_md = extract_strings(data[:65536])
        if raw_md:
            md_parts.append(raw_md)
        if b"Exif\x00\x00" in data or b"GPS" in data:
            hints.append(_hint("media.exif", "P2", "S5", "图片含 EXIF/GPS 等元数据"))
    md_text = "\n".join(x for x in md_parts if x)
    ocr_text = None
    ocr_cfg = os.environ.get("RELEASE_GUARD_OCR_CMD", "").strip()
    if ocr_cfg and file_path and os.path.isfile(file_path):
        try:
            import shlex
            cmd = [x.replace("{path}", file_path) for x in shlex.split(ocr_cfg)]
            p = subprocess.run(cmd, capture_output=True, timeout=120)
            if p.returncode == 0 and p.stdout.strip():
                ocr_text = p.stdout.decode("utf-8", "replace")
        except Exception:
            ocr_text = None
    if ocr_text:
        return rec(display, "image", "full", size, sha, text=(md_text + "\n" + ocr_text), hints=hints)
    return rec(display, "image", "unsupported", size, sha, text=md_text or None,
               reason="图片文字未识别（未启用/未配置 OCR 适配器），无法确认截图是否含密钥、账号或人脸",
               hints=hints)


def _html_data_uri_children(text: str, display: str, depth: int, lim: dict):
    """解码 HTML/SVG 内 base64 data URI 为子对象（命中内嵌图片/文本时参与覆盖与扫描）。"""
    if "data:" not in text or "base64," not in text:
        return []
    children = []
    rx = re.compile(r"data:([\w.+/-]+);base64,([A-Za-z0-9+/=\s]{24,})")
    for i, m in enumerate(rx.finditer(text)):
        if i >= 20:
            break
        mime, payload = m.group(1).lower(), re.sub(r"\s+", "", m.group(2))
        try:
            raw = base64.b64decode(payload, validate=False)
        except Exception:
            continue
        if not raw:
            continue
        sub_disp = "%s!data-uri-%d(%s)" % (display, i, mime)
        if mime.startswith("image/"):
            children.append(_extract_image(raw, sub_disp, len(raw), _sha(raw), lim, None))
        elif mime.startswith("text/") or mime in ("application/json", "application/xml"):
            try:
                txt = raw.decode("utf-8")
                children.append(rec(sub_disp, "text", "full", len(raw), _sha(raw), text=txt))
            except Exception:
                children.append(rec(sub_disp, "binary", "partial", len(raw), _sha(raw),
                                    text=extract_strings(raw), reason="data URI 解码失败"))
        else:
            children.append(rec(sub_disp, "binary", "partial", len(raw), _sha(raw),
                                text=extract_strings(raw), reason="未知 data URI 类型，仅提取可打印字符串"))
    return children


def walk_records(root_rec, parent_id=None, layer="file"):
    """把记录树拍平成 (item, parent_id) 列表；父记录不算在 children 里重复。"""
    items = []

    def visit(r, pid, lyr):
        nid = "%s%04d" % ("i" if lyr == "file" else "d", len(items) + 1)
        item = {
            "id": nid, "layer": lyr, "path": r["display"], "kind": r["kind"],
            "state": r["state"], "reason": r["reason"], "size": r["size"], "sha256": r["sha256"],
            "parent": pid, "has_children": bool(r["children"]),
        }
        items.append((item, r))
        for c in r["children"]:
            visit(c, nid, "object")
    visit(root_rec, parent_id, layer)
    return items