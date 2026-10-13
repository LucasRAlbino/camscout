"""Telnet probe — implemented over a raw socket (telnetlib was removed in 3.13).

Negotiates just enough (refuses all options) to reach the login prompt, then
tries default / IoT-backdoor credentials, watching for a shell prompt.
"""
from __future__ import annotations

import socket
import time

from ..models import Finding, CredStatus
from .base import ProbeContext, creds_to_try

TELNET_PORT = 23
IAC, DONT, DO, WONT, WILL = 255, 254, 253, 252, 251


def _negotiate(sock, data: bytes) -> bytes:
    """Answer telnet option negotiation with refusals; return printable text."""
    out = bytearray()
    i = 0
    reply = bytearray()
    while i < len(data):
        b = data[i]
        if b == IAC and i + 2 < len(data):
            cmd, opt = data[i + 1], data[i + 2]
            if cmd == DO:
                reply += bytes([IAC, WONT, opt])
            elif cmd == WILL:
                reply += bytes([IAC, DONT, opt])
            i += 3
            continue
        if b != IAC:
            out.append(b)
        i += 1
    if reply:
        try:
            sock.sendall(bytes(reply))
        except OSError:
            pass
    return bytes(out)


def _read(sock, timeout=3.0) -> str:
    sock.settimeout(timeout)
    buf = bytearray()
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            chunk = sock.recv(1024)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += _negotiate(sock, chunk)
        low = bytes(buf).lower()
        if any(t in low for t in (b"login:", b"username:", b"password:",
                                  b"# ", b"$ ", b"~ #", b"incorrect")):
            break
    return bytes(buf).decode("latin-1", "replace")


def _login(ip, port, user, pw, timeout):
    try:
        s = socket.create_connection((ip, port), timeout)
    except OSError:
        return None, ""
    banner = _read(s, timeout)
    low = banner.lower()
    try:
        if "login:" in low or "username:" in low:
            s.sendall(user.encode() + b"\r\n")
            r = _read(s, timeout)
            if "password:" in r.lower():
                s.sendall(pw.encode() + b"\r\n")
                r = _read(s, timeout)
        elif "password:" in low:
            s.sendall(pw.encode() + b"\r\n")
            r = _read(s, timeout)
        else:
            r = banner
        low = r.lower()
        # success heuristics: a shell prompt and no failure keyword
        success = (any(p in r for p in ("# ", "$ ", "~ #", "~#"))
                   and "incorrect" not in low and "fail" not in low
                   and "login:" not in low)
        # confirm with a command
        who = ""
        if success:
            s.sendall(b"id 2>/dev/null || whoami\r\n")
            who = _read(s, timeout)
        return (success, who) if success else (False, r), banner
    except OSError:
        return None, banner
    finally:
        try:
            s.close()
        except OSError:
            pass


def probe(ip, port, ctx: ProbeContext):
    res, banner = _login(ip, port, "", "", ctx.timeout)
    if res is None and not banner:
        return None
    f = Finding(protocol="telnet", port=port)
    f.banner = banner.strip().splitlines()[-1][:80] if banner.strip() else ""
    f.notes.append("telnet service")
    f.cred_status = CredStatus.PROTECTED

    for user, pw in creds_to_try("telnet", ctx):
        res, _ = _login(ip, port, user, pw, ctx.timeout)
        if isinstance(res, tuple) and res[0] is True:
            f.cred_status = CredStatus.DEFAULT
            f.credentials = (user, pw)
            f.notes.append(f"telnet shell with {user}:{pw or '<empty>'}")
            who = (res[1] or "").strip().replace("\r", " ")
            if who:
                f.extra["id"] = who[:200]
            break
        time.sleep(0.2)
    return f
