"""ONVIF probe — the standard camera management/streaming API (SOAP/HTTP).

Uses WS-Discovery XAddrs when available, else tries the usual device-service
paths. Sends GetDeviceInformation (fingerprint) and GetStreamUri (playable
RTSP URL) authenticated with a WS-Security UsernameToken (PasswordDigest),
testing default credentials.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

from ..models import Finding, CredStatus
from .base import ProbeContext, creds_to_try

DEVICE_SERVICE_PATHS = [
    "/onvif/device_service",
    "/onvif/services",
    "/onvif/Device",
]

_NS = ('xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
       'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
       'xmlns:trt="http://www.onvif.org/ver10/media/wsdl" '
       'xmlns:tt="http://www.onvif.org/ver10/schema"')


def _security_header(user, password):
    if user is None:
        return ""
    nonce = os.urandom(16)
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = base64.b64encode(
        hashlib.sha1(nonce + created.encode() + password.encode()).digest()
    ).decode()
    nonce_b64 = base64.b64encode(nonce).decode()
    return f"""<s:Header>
 <Security s:mustUnderstand="1" xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
  <UsernameToken>
   <Username>{user}</Username>
   <Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">{digest}</Password>
   <Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">{nonce_b64}</Nonce>
   <Created xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">{created}</Created>
  </UsernameToken>
 </Security>
</s:Header>"""


def _envelope(body, user=None, password=None):
    return (f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<s:Envelope {_NS}>{_security_header(user, password)}'
            f'<s:Body>{body}</s:Body></s:Envelope>')


def _soap(ip, port, path, body, action, user=None, password=None, timeout=4.0):
    env = _envelope(body, user, password).encode()
    headers = {"Content-Type": f'application/soap+xml; charset=utf-8; action="{action}"'}
    try:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("POST", path, env, headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", "replace")
        conn.close()
        return resp.status, data
    except (OSError, http.client.HTTPException):
        return 0, ""


def _find(text, tag):
    m = re.search(rf"<(?:[\w]+:)?{tag}[^>]*>([^<]+)</(?:[\w]+:)?{tag}>", text)
    return m.group(1).strip() if m else ""


def _service_path(ip, port, timeout):
    """Find a working device_service path; returns path or None."""
    body = "<tds:GetDeviceInformation/>"
    for path in DEVICE_SERVICE_PATHS:
        status, data = _soap(ip, port, path, body,
                             "http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation",
                             timeout=timeout)
        if status and ("GetDeviceInformationResponse" in data
                       or "Sender" in data or "NotAuthorized" in data
                       or "Fault" in data):
            return path
    return None


def probe(ip, port, ctx: ProbeContext):
    # prefer a discovered XAddr if present
    path = None
    for xa in ctx.onvif_xaddrs.get(ip, []):
        u = urlparse(xa)
        if u.port in (None, port) or True:
            path = u.path or "/onvif/device_service"
            break
    if path is None:
        path = _service_path(ip, port, ctx.timeout)
    if path is None:
        return None

    f = Finding(protocol="onvif", port=port)
    f.notes.append(f"ONVIF device service at {path}")

    # unauthenticated GetDeviceInformation?
    body = "<tds:GetDeviceInformation/>"
    status, data = _soap(ip, port, path, body,
                         "http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation",
                         timeout=ctx.timeout)
    if "GetDeviceInformationResponse" in data:
        f.cred_status = CredStatus.NO_AUTH
        _fill_device_info(f, data)
        _get_stream(ip, port, path, None, None, ctx, f)
        return f

    f.cred_status = CredStatus.PROTECTED
    for user, pw in creds_to_try("onvif", ctx):
        status, data = _soap(ip, port, path, body,
                             "http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation",
                             user=user, password=pw, timeout=ctx.timeout)
        if "GetDeviceInformationResponse" in data:
            f.cred_status = CredStatus.DEFAULT
            f.credentials = (user, pw)
            _fill_device_info(f, data)
            _get_stream(ip, port, path, user, pw, ctx, f)
            break
    return f


def _fill_device_info(f, data):
    mfr = _find(data, "Manufacturer")
    model = _find(data, "Model")
    fw = _find(data, "FirmwareVersion")
    f.product = " ".join(x for x in (mfr, model, fw) if x)
    f.extra["onvif"] = {"manufacturer": mfr, "model": model, "firmware": fw}


def _get_stream(ip, port, dev_path, user, pw, ctx, f):
    """GetProfiles -> GetStreamUri to produce a playable RTSP URL."""
    media_path = dev_path.replace("device_service", "media_service")
    if media_path == dev_path:
        media_path = "/onvif/media_service"
    _, prof = _soap(ip, port, media_path, "<trt:GetProfiles/>",
                    "http://www.onvif.org/ver10/media/wsdl/GetProfiles",
                    user=user, password=pw, timeout=ctx.timeout)
    tokens = re.findall(r'token="([^"]+)"', prof) or re.findall(r"token='([^']+)'", prof)
    for tok in (tokens[:2] or [None]):
        body = (f'<trt:GetStreamUri><trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream>'
                f'<tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport>'
                f'</trt:StreamSetup>'
                f'<trt:ProfileToken>{tok or ""}</trt:ProfileToken></trt:GetStreamUri>')
        _, uri = _soap(ip, port, media_path, body,
                       "http://www.onvif.org/ver10/media/wsdl/GetStreamUri",
                       user=user, password=pw, timeout=ctx.timeout)
        u = _find(uri, "Uri")
        if u:
            if user and "://" in u and "@" not in u:
                u = u.replace("://", f"://{user}:{pw}@", 1)
            if u not in f.stream_urls:
                f.stream_urls.append(u)
