"""DVRIP / Sofia probe (XiongMai, and the many OEM DVRs/IPCs that use it).

Self-contained minimal client: login with the Sofia MD5 hash, pull SystemInfo
for a fingerprint, expose the DVRIP stream URL, and optionally grab a JPEG
snapshot via OPSNAP. Port 34567/tcp.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import time

from ..models import Finding, CredStatus
from .base import ProbeContext, creds_to_try

DVRIP_PORT = 34567


def _sofia_hash(password: str = "") -> str:
    md5 = hashlib.md5(password.encode("utf-8")).digest()
    chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    return "".join(chars[(a + b) % 62] for a, b in zip(md5[::2], md5[1::2]))


class DVRIPClient:
    def __init__(self, ip, port=DVRIP_PORT, timeout=3.0):
        self.ip, self.port, self.timeout = ip, port, timeout
        self.sock = None
        self.session = 0
        self.seq = 0

    def connect(self):
        self.sock = socket.create_connection((self.ip, self.port), self.timeout)
        self.sock.settimeout(self.timeout)

    def close(self):
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass

    def _send(self, msgid, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        pkt = struct.pack("BB2xII2xHI", 255, 0, self.session, self.seq,
                          msgid, len(body) + 2) + body + b"\x0a\x00"
        self.sock.sendall(pkt)
        self.seq += 1
        head = self._recvn(20)
        if len(head) < 20:
            return None
        _, _, self.session, _, _, ln = struct.unpack("BB2xII2xHI", head)
        data = self._recvn(ln)
        text = data.decode("utf-8", "ignore")
        i = text.find("{")
        if i < 0:
            return None
        try:
            obj, _ = json.JSONDecoder().raw_decode(text[i:])
            return obj
        except json.JSONDecodeError:
            return None

    def _recvn(self, n):
        buf = bytearray()
        while len(buf) < n:
            try:
                chunk = self.sock.recv(n - len(buf))
            except socket.timeout:
                break
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    def login(self, user, password):
        r = self._send(1000, {
            "EncryptType": "MD5", "LoginType": "DVRIP-Web",
            "PassWord": _sofia_hash(password), "UserName": user,
        })
        if r and r.get("Ret") in (100, 515):
            self.session = int(r.get("SessionID", "0x0"), 16)
            return True
        return False

    def get_info(self, name, code=1042):
        return self._send(code, {"Name": name, "SessionID": "0x%08X" % self.session})

    def _send_only(self, msgid, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        pkt = struct.pack("BB2xII2xHI", 255, 0, self.session, self.seq,
                          msgid, len(body) + 2) + body + b"\x0a\x00"
        self.sock.sendall(pkt)
        self.seq += 1

    def _reassemble_jpeg(self):
        """Reassemble the binary media payload that follows OPSNAP into JPEG bytes.

        DVRIP media packets use a 20-byte header ("BB2xIIBBHI") carrying total/
        current fragment counters; the first fragment starts with a 4-byte data
        type (0x1FE = JPEG frame, or 0xFFD8FFE0 = raw JPEG in-line).
        """
        length = 0
        buf = bytearray()
        deadline = time.time() + self.timeout
        while True:
            head = self._recvn(20)
            if len(head) < 20:
                return bytes(buf) if buf else None
            _, _, _, _, _total, _cur, _msgid, len_data = struct.unpack(
                "BB2xIIBBHI", head)
            packet = self._recvn(len_data)
            frame_len = 0
            if length == 0:
                if len(packet) < 4:
                    return None
                (data_type,) = struct.unpack(">I", packet[:4])
                if data_type == 0xFFD8FFE0:          # raw JPEG in this packet
                    return packet
                if data_type == 0x1FE:               # JPEG frame w/ 16-byte header
                    frame_len = 16
                    (_media, _fps, _w, _h, _dt, length) = struct.unpack(
                        "BBBBII", packet[4:16])
                else:
                    # not a JPEG stream (video/audio/info) — bail
                    return None
            buf.extend(packet[frame_len:])
            length -= len(packet) - frame_len
            if length <= 0:
                return bytes(buf)
            if time.time() > deadline:
                return bytes(buf) if buf else None

    def snapshot(self, path, channel=0):
        """Request a JPEG via OPSNAP and reassemble the image that follows.

        Returns True on success. Many hardened XM firmwares answer OPSNAP with
        Ret=103 (unsupported) and no image — callers should fall back to
        grab_live_frame() in that case.
        """
        try:
            self._send_only(1560, {
                "Name": "OPSNAP", "SessionID": "0x%08X" % self.session,
                "OPSNAP": {"Channel": channel}})
            self.sock.settimeout(self.timeout)
            head = self._recvn(20)
            if len(head) < 20:
                return False
            _, _, _, _, _t, _c, msgid, ln = struct.unpack("BB2xIIBBHI", head)
            body = self._recvn(ln)
            # If the reply is JSON, OPSNAP is unsupported / returned a status.
            if body[:1] == b"{":
                return False
            data_type = struct.unpack(">I", body[:4])[0] if len(body) >= 4 else 0
            if data_type == 0xFFD8FFE0:
                data = body
            elif data_type == 0x1FE:
                length = struct.unpack("BBBBII", body[4:16])[5]
                data = bytearray(body[16:])
                while len(data) < length:
                    h = self._recvn(20)
                    if len(h) < 20:
                        break
                    ln2 = struct.unpack("BB2xIIBBHI", h)[7]
                    data += self._recvn(ln2)
            else:
                return False
            start = data.find(b"\xff\xd8")
            end = data.rfind(b"\xff\xd9")
            if start >= 0 and end > start:
                with open(path, "wb") as f:
                    f.write(bytes(data[start:end + 2]))
                return True
        except (OSError, struct.error):
            pass
        return False

    def _read_media_frame(self):
        """Read one DVRIP media frame. Returns (kind, payload) or (None, None).

        kind: 'I' (H.264/5 keyframe), 'P' (interframe), 'audio', 'info'.
        """
        length = 0
        buf = bytearray()
        kind = None
        while True:
            head = self._recvn(20)
            if len(head) < 20:
                return None, None
            ln = struct.unpack("BB2xIIBBHI", head)[7]
            packet = self._recvn(ln)
            frame_len = 0
            if length == 0:
                if len(packet) < 8:
                    return None, None
                data_type = struct.unpack(">I", packet[:4])[0]
                if data_type in (0x1FC, 0x1FE):        # I-frame / jpeg
                    frame_len = 16
                    length = struct.unpack("BBBBII", packet[4:16])[5]
                    kind = "I"
                elif data_type == 0x1FD:               # P-frame
                    frame_len = 8
                    length = struct.unpack("I", packet[4:8])[0]
                    kind = "P"
                elif data_type == 0x1FA:               # audio
                    frame_len = 8
                    length = struct.unpack("BBH", packet[4:8])[2]
                    kind = "audio"
                elif data_type == 0x1F9:               # info
                    frame_len = 8
                    length = struct.unpack("BBH", packet[4:8])[2]
                    kind = "info"
                else:
                    return None, None
            buf.extend(packet[frame_len:])
            length -= len(packet) - frame_len
            if length <= 0:
                return kind, bytes(buf)

    def grab_live_frame(self, path, channel=0, stream="Main",
                        max_seconds=5.0, min_bytes=20000):
        """Pull the live H.264/5 stream, collect from the first keyframe, and
        decode one JPEG with ffmpeg. Falls back to saving raw .h264 if ffmpeg
        is unavailable. Returns the written path or None."""
        import time as _t
        params = {"Channel": channel, "CombinMode": "NONE",
                  "StreamType": stream, "TransMode": "TCP"}
        claim = self._send(1413, {"Name": "OPMonitor",
                                  "SessionID": "0x%08X" % self.session,
                                  "OPMonitor": {"Action": "Claim", "Parameter": params}})
        if not claim or claim.get("Ret") not in (100, 515):
            return None
        self._send_only(1410, {"Name": "OPMonitor",
                               "SessionID": "0x%08X" % self.session,
                               "OPMonitor": {"Action": "Start", "Parameter": params}})
        self.sock.settimeout(self.timeout)
        raw = bytearray()
        got_key = False
        deadline = _t.time() + max_seconds
        try:
            while _t.time() < deadline:
                kind, payload = self._read_media_frame()
                if kind is None:
                    break
                if kind == "I":
                    got_key = True
                if kind in ("I", "P") and got_key:
                    raw += payload
                if got_key and len(raw) >= min_bytes:
                    break
        except (OSError, struct.error):
            pass
        finally:
            try:
                self._send_only(1410, {"Name": "OPMonitor",
                                       "SessionID": "0x%08X" % self.session,
                                       "OPMonitor": {"Action": "Stop",
                                                     "Parameter": params}})
            except OSError:
                pass
        if not raw:
            return None
        # try to decode a JPEG via ffmpeg
        import shutil, subprocess
        ff = shutil.which("ffmpeg")
        if ff and path.endswith(".jpg"):
            try:
                p = subprocess.run(
                    [ff, "-y", "-loglevel", "error", "-f", "h264",
                     "-i", "pipe:0", "-frames:v", "1", "-q:v", "3", path],
                    input=bytes(raw), timeout=15,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if p.returncode == 0 and os.path.exists(path) and os.path.getsize(path):
                    return path
            except (OSError, subprocess.TimeoutExpired):
                pass
        # fallback: dump raw elementary stream
        raw_path = path[:-4] + ".h264" if path.endswith(".jpg") else path
        with open(raw_path, "wb") as f:
            f.write(bytes(raw))
        return raw_path


def open_live(ip, port, creds, timeout=5.0, stream="Main", player="ffplay",
              win_size=None):
    """Open a live DVRIP view by piping the OPMonitor H.264 stream into ffplay.

    DVRIP is proprietary, so standard players can't open a dvrip:// URL — we
    pull the elementary stream and feed it to ffplay over stdin. Returns the
    ffplay Popen object (a pump thread keeps it fed) or None on failure.
    """
    import shutil
    import subprocess
    import threading

    ff = shutil.which(player) or shutil.which("ffplay")
    if not ff:
        return None
    user, pw = creds if creds else ("admin", "")
    try:
        c = DVRIPClient(ip, port, timeout)
        c.connect()
        if not c.login(user, pw):
            c.close()
            return None
    except OSError:
        return None

    cmd = [ff, "-hide_banner", "-loglevel", "error",
           "-fflags", "nobuffer", "-flags", "low_delay",
           "-f", "h264", "-i", "pipe:0",
           "-window_title", f"camscout {ip} (DVRIP live)"]
    if win_size:
        w, h = win_size
        cmd += ["-x", str(w), "-y", str(h)]
    proc = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL)

    params = {"Channel": 0, "CombinMode": "NONE",
              "StreamType": stream, "TransMode": "TCP"}

    def pump():
        try:
            claim = c._send(1413, {"Name": "OPMonitor",
                                   "SessionID": "0x%08X" % c.session,
                                   "OPMonitor": {"Action": "Claim", "Parameter": params}})
            if not claim or claim.get("Ret") not in (100, 515):
                return
            c._send_only(1410, {"Name": "OPMonitor",
                                "SessionID": "0x%08X" % c.session,
                                "OPMonitor": {"Action": "Start", "Parameter": params}})
            c.sock.settimeout(timeout)
            got_key = False
            while proc.poll() is None:
                kind, payload = c._read_media_frame()
                if kind is None:
                    break
                if kind == "I":
                    got_key = True
                if got_key and kind in ("I", "P"):
                    try:
                        proc.stdin.write(payload)
                        proc.stdin.flush()
                    except (BrokenPipeError, OSError):
                        break
        except (OSError, struct.error):
            pass
        finally:
            try:
                c._send_only(1410, {"Name": "OPMonitor",
                                    "SessionID": "0x%08X" % c.session,
                                    "OPMonitor": {"Action": "Stop", "Parameter": params}})
            except OSError:
                pass
            c.close()
            try:
                proc.stdin.close()
            except OSError:
                pass

    threading.Thread(target=pump, daemon=True).start()
    return proc


def probe(ip, port, ctx: ProbeContext):
    f = Finding(protocol="dvrip", port=port)
    try:
        c = DVRIPClient(ip, port, ctx.timeout)
        c.connect()
    except OSError:
        return None
    f.notes.append("DVRIP/Sofia service (XiongMai family)")

    worked = None
    for user, pw in creds_to_try("dvrip", ctx):
        try:
            c.close(); c.connect()
            if c.login(user, pw):
                worked = (user, pw)
                break
        except OSError:
            continue
        time.sleep(0.2)

    if worked is None:
        f.cred_status = CredStatus.PROTECTED
        f.notes.append("login required; default creds did not work")
        c.close()
        return f

    f.cred_status = CredStatus.DEFAULT
    f.credentials = worked
    try:
        info = c.get_info("SystemInfo", code=1020) or {}
        hw = info.get("HardWare", "")
        sw = info.get("SoftWareVersion", "")
        f.product = f"{hw} {sw}".strip()
        f.extra["system_info"] = {k: info.get(k) for k in
                                  ("HardWare", "SoftWareVersion", "SerialNo",
                                   "BuildTime") if k in info}
    except Exception:
        pass

    # DVRIP itself carries the video; open_live() streams it via ffplay.
    u, p = worked
    f.stream_urls.append(f"dvrip://{u}:{p}@{ip}:{port} (channel 0 — use --open / a DVRIP viewer)")
    # Only advertise the RTSP path when 554 is actually listening (many Sofia
    # IPCs keep it closed and only speak DVRIP).
    from ..utils import tcp_connect
    if tcp_connect(ip, 554, 1.0):
        cred = f"{u}:{p}@"
        f.stream_urls.append(f"rtsp://{cred}{ip}:554/user={u}&password={p}"
                             f"&channel=1&stream=0.sdp")
    else:
        f.notes.append("RTSP (554) closed — video only via DVRIP (--open)")

    if ctx.snapshot_dir:
        os.makedirs(ctx.snapshot_dir, exist_ok=True)
        path = os.path.join(ctx.snapshot_dir, f"{ip}_dvrip.jpg")
        if c.snapshot(path):
            f.snapshot = path
            f.notes.append("snapshot captured via OPSNAP")
        else:
            # OPSNAP unsupported on this firmware — pull a frame from live video
            out = c.grab_live_frame(path)
            if out:
                f.snapshot = out
                f.notes.append("frame captured from live DVRIP stream"
                               + ("" if out.endswith(".jpg")
                                  else " (raw .h264 — install ffmpeg to decode)"))
    c.close()
    return f
