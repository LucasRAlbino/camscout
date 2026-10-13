"""RTSP probe — the actual video transport for most IP cameras (554/tcp).

Sends OPTIONS then DESCRIBE, handles Basic/Digest auth, and reports whether
the stream is open, default-credentialed, or protected. Tries a list of
common per-vendor stream paths so the reported URL is directly playable.
"""
from __future__ import annotations

import socket

from ..models import Finding, CredStatus
from .base import ProbeContext, creds_to_try
from ..utils import parse_www_authenticate, digest_response, basic_auth

RTSP_PORT = 554

# Common stream paths across vendors; first that answers 200 wins.
COMMON_PATHS = [
    "/",
    "/Streaming/Channels/101",           # Hikvision
    "/Streaming/Channels/1",
    "/cam/realmonitor?channel=1&subtype=0",  # Dahua
    "/live/ch00_0",
    "/live/ch0",
    "/live/main",
    "/live0.264",
    "/h264/ch1/main/av_stream",
    "/11",
    "/12",
    "/user=admin&password=&channel=1&stream=0.sdp",  # XiongMai / OEM
    "/onvif1",
    "/av0_0",
    "/media/video1",
    "/videoMain",
    "/1/stream1",
]


class RTSPConn:
    def __init__(self, ip, port, timeout):
        self.ip, self.port, self.timeout = ip, port, timeout
        self.cseq = 0

    def request(self, method, path, headers=None):
        """One-shot RTSP request. Returns (status_code, headers_dict, raw)."""
        self.cseq += 1
        url = f"rtsp://{self.ip}:{self.port}{path}"
        lines = [f"{method} {url} RTSP/1.0",
                 f"CSeq: {self.cseq}",
                 "User-Agent: camscout"]
        for k, v in (headers or {}).items():
            lines.append(f"{k}: {v}")
        req = ("\r\n".join(lines) + "\r\n\r\n").encode()
        try:
            s = socket.create_connection((self.ip, self.port), self.timeout)
            s.settimeout(self.timeout)
            s.sendall(req)
            data = s.recv(4096)
            s.close()
        except OSError:
            return None, {}, ""
        text = data.decode("latin-1", "replace")
        first = text.split("\r\n", 1)[0]
        code = 0
        parts = first.split()
        if len(parts) >= 2 and parts[1].isdigit():
            code = int(parts[1])
        hdrs = {}
        for line in text.split("\r\n")[1:]:
            if not line.strip():
                break
            k, _, v = line.partition(":")
            hdrs[k.strip().lower()] = v.strip()
        return code, hdrs, text


def _auth_header(method, path, user, pw, www_auth):
    chal = parse_www_authenticate(www_auth)
    if chal.get("scheme") == "digest":
        return digest_response(user, pw, method, path, chal)
    return basic_auth(user, pw)


def probe(ip, port, ctx: ProbeContext):
    f = Finding(protocol="rtsp", port=port)
    conn = RTSPConn(ip, port, ctx.timeout)
    code, hdrs, raw = conn.request("OPTIONS", "/")
    if code == 0:
        return None
    f.banner = hdrs.get("server", "")
    f.notes.append("RTSP service")

    # DESCRIBE on '/' — 200 means no auth; 401 means we must authenticate.
    code, hdrs, raw = conn.request("DESCRIBE", "/",
                                   {"Accept": "application/sdp"})
    if code == 200:
        f.cred_status = CredStatus.NO_AUTH
        f.stream_urls.append(f"rtsp://{ip}:{port}/")
        f.notes.append("stream described without authentication")
        return f
    if code not in (401, 403):
        # Some devices 404 on '/', still need a real path — try common paths anon.
        for path in COMMON_PATHS[1:]:
            c2, h2, _ = conn.request("DESCRIBE", path, {"Accept": "application/sdp"})
            if c2 == 200:
                f.cred_status = CredStatus.NO_AUTH
                f.stream_urls.append(f"rtsp://{ip}:{port}{path}")
                return f
            if c2 in (401, 403):
                hdrs = h2
                break
        else:
            f.cred_status = CredStatus.UNKNOWN
            return f

    www = hdrs.get("www-authenticate", "")
    f.cred_status = CredStatus.PROTECTED

    for user, pw in creds_to_try("rtsp", ctx):
        auth = _auth_header("DESCRIBE", f"rtsp://{ip}:{port}/", user, pw, www)
        code, h, _ = conn.request("DESCRIBE", "/",
                                  {"Accept": "application/sdp",
                                   "Authorization": auth})
        if code == 200:
            f.cred_status = CredStatus.DEFAULT
            f.credentials = (user, pw)
            cred = f"{user}:{pw}@"
            f.stream_urls.append(f"rtsp://{cred}{ip}:{port}/")
            # add a couple vendor paths for convenience
            for path in COMMON_PATHS[1:5]:
                f.stream_urls.append(f"rtsp://{cred}{ip}:{port}{path}")
            f.notes.append(f"authenticated with default creds {user}:{pw or '<empty>'}")
            break
    return f
