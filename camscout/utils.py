"""Small networking helpers shared by the protocol probes."""
from __future__ import annotations

import hashlib
import os
import socket
import time


def tcp_connect(ip: str, port: int, timeout: float = 1.5) -> bool:
    """Return True if a TCP connection to ip:port succeeds."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


def grab_banner(ip: str, port: int, timeout: float = 2.0, send: bytes | None = None) -> str:
    """Connect, optionally send a probe, and return the first response chunk."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((ip, port)) != 0:
            return ""
        if send:
            s.sendall(send)
        data = s.recv(2048)
        return data.decode("latin-1", "replace").strip()
    except OSError:
        return ""
    finally:
        s.close()


def reverse_dns(ip: str, timeout: float = 1.0) -> str:
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""
    finally:
        socket.setdefaulttimeout(None)


def local_ip_for(target: str = "8.8.8.8") -> str:
    """Best-effort local source IP (used for callbacks / WS-Discovery)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target, 80))
        return s.getsockname()[0]
    except OSError:
        return "0.0.0.0"
    finally:
        s.close()


# ---------------------------------------------------------------------------
# HTTP Digest authentication (shared by RTSP and HTTP probes)
# ---------------------------------------------------------------------------
def _h(data: str) -> str:
    return hashlib.md5(data.encode("utf-8")).hexdigest()


def parse_www_authenticate(header: str) -> dict:
    """Parse a WWW-Authenticate header value into {scheme, realm, nonce, ...}."""
    out = {}
    header = header.strip()
    if not header:
        return out
    scheme, _, rest = header.partition(" ")
    out["scheme"] = scheme.lower()
    # split key="value" pairs, tolerating commas inside quotes
    parts, buf, in_q = [], "", False
    for ch in rest:
        if ch == '"':
            in_q = not in_q
        if ch == "," and not in_q:
            parts.append(buf); buf = ""
        else:
            buf += ch
    if buf:
        parts.append(buf)
    for p in parts:
        k, _, v = p.strip().partition("=")
        out[k.strip().lower()] = v.strip().strip('"')
    return out


def digest_response(user, password, method, uri, chal, nc="00000001",
                    cnonce=None) -> str:
    """Build an Authorization: Digest header value for the given challenge."""
    realm = chal.get("realm", "")
    nonce = chal.get("nonce", "")
    qop = chal.get("qop", "")
    algorithm = chal.get("algorithm", "MD5")
    cnonce = cnonce or _h(str(time.time()) + os.urandom(4).hex())[:16]
    ha1 = _h(f"{user}:{realm}:{password}")
    if algorithm.lower() == "md5-sess":
        ha1 = _h(f"{ha1}:{nonce}:{cnonce}")
    ha2 = _h(f"{method}:{uri}")
    if qop:
        resp = _h(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
    else:
        resp = _h(f"{ha1}:{nonce}:{ha2}")
    hdr = (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", '
           f'uri="{uri}", response="{resp}"')
    if qop:
        hdr += f', qop={qop}, nc={nc}, cnonce="{cnonce}"'
    if "opaque" in chal:
        hdr += f', opaque="{chal["opaque"]}"'
    if algorithm:
        hdr += f', algorithm={algorithm}'
    return hdr


def basic_auth(user: str, password: str) -> str:
    import base64
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return f"Basic {token}"
