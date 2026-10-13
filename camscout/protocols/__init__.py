"""Protocol probe registry.

Each probe module exposes ``probe(ip, port, ctx) -> Finding | None``.
"""
from . import dvrip, rtsp, onvif, http_cam, ssh, telnet, ftp

REGISTRY = {
    "dvrip":  dvrip.probe,
    "rtsp":   rtsp.probe,
    "onvif":  onvif.probe,
    "http":   http_cam.probe,
    "ssh":    ssh.probe,
    "telnet": telnet.probe,
    "ftp":    ftp.probe,
}


def get(name):
    return REGISTRY.get(name)
