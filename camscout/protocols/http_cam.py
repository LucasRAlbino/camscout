"""HTTP(S) probe — web UI fingerprint, default-cred check and snapshot grab.

Identifies the vendor from Server header / page title, tests default creds via
Basic or Digest auth, and pulls a still image from well-known snapshot/MJPEG
endpoints so the finding includes a viewable frame or stream URL.
"""
from __future__ import annotations

import http.client
import os
import re
import ssl

from ..models import Finding, CredStatus
from .base import ProbeContext, creds_to_try
from ..utils import parse_www_authenticate, digest_response, basic_auth

TLS_PORTS = {443, 8443}

# path -> (kind) ; kind "img" = snapshot jpeg, "mjpg" = motion jpeg stream
SNAPSHOT_PATHS = [
    ("/ISAPI/Streaming/channels/101/picture", "img"),   # Hikvision
    ("/cgi-bin/snapshot.cgi", "img"),                    # Dahua / generic
    ("/cgi-bin/snapshot.cgi?channel=1", "img"),
    ("/snapshot.jpg", "img"),
    ("/snap.jpg", "img"),
    ("/image/jpeg.cgi", "img"),
    ("/tmpfs/auto.jpg", "img"),                          # many OEM
    ("/onvifsnapshot/media_service/snapshot", "img"),
    ("/jpg/image.jpg", "img"),
    ("/video.cgi", "mjpg"),
    ("/video.mjpg", "mjpg"),
    ("/mjpg/video.mjpg", "mjpg"),                        # Axis
    ("/videostream.cgi", "mjpg"),                        # Foscam / OEM
]

VENDOR_SIGNS = [
    (re.compile(r"hikvision|/doc/page|webs", re.I), "Hikvision"),
    (re.compile(r"dahua|dh_web|dvr", re.I), "Dahua"),
    (re.compile(r"axis", re.I), "Axis"),
    (re.compile(r"foscam|ipcam", re.I), "Foscam"),
    (re.compile(r"reolink", re.I), "Reolink"),
    (re.compile(r"xiongmai|sofia|netsurveillance|dvrdvs", re.I), "XiongMai/OEM"),
    (re.compile(r"boa/|goahead|webserver", re.I), "Embedded webserver"),
]


def _conn(ip, port, timeout):
    if port in TLS_PORTS:
        ctx = ssl._create_unverified_context()
        return http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
    return http.client.HTTPConnection(ip, port, timeout=timeout)


def _get(ip, port, path, timeout, headers=None, want_body=True):
    try:
        c = _conn(ip, port, timeout)
        c.request("GET", path, headers=headers or {})
        r = c.getresponse()
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        body = r.read(200000) if want_body else b""
        c.close()
        return r.status, hdrs, body
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return 0, {}, b""


def _auth_for(status, hdrs, method, path, user, pw):
    www = hdrs.get("www-authenticate", "")
    chal = parse_www_authenticate(www)
    if chal.get("scheme") == "digest":
        return digest_response(user, pw, method, path, chal)
    return basic_auth(user, pw)


def probe(ip, port, ctx: ProbeContext):
    status, hdrs, body = _get(ip, port, "/", ctx.timeout)
    if status == 0:
        return None
    f = Finding(protocol="http" + ("s" if port in TLS_PORTS else ""), port=port)
    f.banner = hdrs.get("server", "")
    text = body.decode("latin-1", "replace")
    title = re.search(r"<title>([^<]+)</title>", text, re.I)
    blob = f"{f.banner} {title.group(1) if title else ''} {text[:2000]}"
    for rx, name in VENDOR_SIGNS:
        if rx.search(blob):
            f.product = name
            break
    if title:
        f.notes.append(f"title: {title.group(1).strip()[:60]}")

    creds = None
    if status == 401:
        f.cred_status = CredStatus.PROTECTED
        for user, pw in creds_to_try("http", ctx):
            auth = _auth_for(status, hdrs, "GET", "/", user, pw)
            s2, h2, _ = _get(ip, port, "/", ctx.timeout, {"Authorization": auth})
            if s2 and s2 not in (401, 403):
                f.cred_status = CredStatus.DEFAULT
                f.credentials = creds = (user, pw)
                f.notes.append(f"web login with default creds {user}:{pw or '<empty>'}")
                break
    else:
        f.cred_status = CredStatus.NO_AUTH
        f.notes.append("web UI reachable without auth")

    _try_snapshots(ip, port, ctx, f, creds)
    return f


def _try_snapshots(ip, port, ctx, f, creds):
    scheme = "https" if port in TLS_PORTS else "http"
    for path, kind in SNAPSHOT_PATHS:
        headers = {}
        # first attempt unauth, then with creds if we have them
        for attempt_creds in (None, creds):
            if attempt_creds:
                # try basic first; digest handled on 401 below
                headers = {"Authorization": basic_auth(*attempt_creds)}
            status, hdrs, body = _get(ip, port, path, ctx.timeout, headers)
            if status == 401 and attempt_creds:
                auth = _auth_for(status, hdrs, "GET", path, *attempt_creds)
                status, hdrs, body = _get(ip, port, path, ctx.timeout,
                                          {"Authorization": auth})
            ctype = hdrs.get("content-type", "")
            if status == 200 and kind == "img" and body[:2] == b"\xff\xd8":
                cred = ""
                if attempt_creds:
                    cred = f"{attempt_creds[0]}:{attempt_creds[1]}@"
                f.stream_urls.append(f"{scheme}://{cred}{ip}:{port}{path}")
                if ctx.snapshot_dir:
                    os.makedirs(ctx.snapshot_dir, exist_ok=True)
                    sp = os.path.join(ctx.snapshot_dir, f"{ip}_{port}_http.jpg")
                    with open(sp, "wb") as fh:
                        fh.write(body)
                    f.snapshot = sp
                    f.notes.append(f"snapshot captured from {path}")
                return
            if status == 200 and kind == "mjpg" and "multipart" in ctype:
                cred = f"{attempt_creds[0]}:{attempt_creds[1]}@" if attempt_creds else ""
                f.stream_urls.append(f"{scheme}://{cred}{ip}:{port}{path}")
                f.notes.append(f"MJPEG stream at {path}")
                return
