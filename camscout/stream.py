"""Helpers to view or capture the video streams that a scan turns up.

Uses external players/tools when present (ffplay, vlc, ffmpeg). Nothing here
is required for scanning — it just makes the streams that were found watchable.
"""
from __future__ import annotations

import os
import shutil
import subprocess


def _which(*names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def open_stream(url: str, win_size=None):
    """Open a stream URL in ffplay or VLC (non-blocking). Returns the Popen, or None.

    win_size is an optional (width, height) tuple for the player window.
    """
    player = _which("ffplay")
    if player:
        cmd = [player, "-loglevel", "error", "-rtsp_transport", "tcp"]
        if win_size:
            cmd += ["-x", str(win_size[0]), "-y", str(win_size[1])]
        cmd.append(url)
        return subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
    vlc = _which("vlc", "cvlc")
    if vlc:
        cmd = [vlc]
        if win_size:
            cmd += [f"--width={win_size[0]}", f"--height={win_size[1]}"]
        cmd.append(url)
        return subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
    return None


def grab_frame(url: str, out_path: str, timeout: int = 15) -> bool:
    """Save a single JPEG frame from an RTSP/HTTP stream using ffmpeg."""
    ff = _which("ffmpeg")
    if not ff:
        return False
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    cmd = [ff, "-y", "-loglevel", "error"]
    if url.startswith("rtsp"):
        cmd += ["-rtsp_transport", "tcp"]
    cmd += ["-i", url, "-frames:v", "1", "-q:v", "3", out_path]
    try:
        subprocess.run(cmd, timeout=timeout, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
        return os.path.exists(out_path) and os.path.getsize(out_path) > 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def players_available() -> dict:
    return {
        "ffplay": bool(_which("ffplay")),
        "vlc": bool(_which("vlc", "cvlc")),
        "ffmpeg": bool(_which("ffmpeg")),
    }
