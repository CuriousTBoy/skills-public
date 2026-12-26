#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Windows DPAPI 本地加解密（仅当前登录用户可解），用于身份词库与证据原值。

无第三方依赖；非 Windows 平台调用 protect/unprotect 会明确报错，不静默降级为明文。
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os

IS_WINDOWS = os.name == "nt"


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _make_blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data) or 1)
    blob = _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return blob, buf


def _call(func_name: str, data: bytes) -> bytes:
    if not IS_WINDOWS:
        raise RuntimeError("DPAPI 仅支持 Windows；请勿在非 Windows 平台存放身份词库或证据原值")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob, _buf = _make_blob(data)
    out_blob = _DataBlob()
    func = getattr(crypt32, func_name)
    func.argtypes = [
        ctypes.POINTER(_DataBlob), ctypes.c_wchar_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(_DataBlob),
    ]
    func.restype = wt.BOOL
    ok = func(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob))
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def protect(data: bytes) -> bytes:
    """用 DPAPI 加密（绑定当前 Windows 用户）。"""
    return _call("CryptProtectData", data)


def unprotect(data: bytes) -> bytes:
    """解密 DPAPI 密文；换用户/换机器会失败。"""
    return _call("CryptUnprotectData", data)


def protect_file(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(protect(data))


def unprotect_file(path: str) -> bytes:
    with open(path, "rb") as f:
        return unprotect(f.read())