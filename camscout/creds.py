"""Default / common credential lists for IP cameras, DVRs and IoT gear.

Kept deliberately small and high-signal: the goal is to flag devices still
on factory defaults, not to brute force. Each protocol pulls the slice it
needs. Order matters — most common first — and callers cap attempts to
avoid tripping account lockouts.
"""

# (user, password). "" means empty password.
CAMERA_DEFAULTS = [
    ("admin", ""),
    ("admin", "admin"),
    ("admin", "12345"),
    ("admin", "123456"),
    ("admin", "1234"),
    ("admin", "password"),
    ("admin", "888888"),
    ("admin", "123456789"),
    ("admin", "admin123"),
    ("admin", "meinsm"),          # Dahua
    ("admin", "9999"),
    ("admin", "1111"),
    ("root", "root"),
    ("root", "12345"),
    ("root", "pass"),
    ("supervisor", "supervisor"),
    ("service", "service"),
    ("user", "user"),
    ("guest", "guest"),
    ("admin", "4321"),
]

# Well-known hardcoded / backdoor creds seen on XiongMai, Dahua, Hikvision,
# and many Mirai-targeted DVRs. Used for telnet/ssh where relevant.
IOT_BACKDOOR = [
    ("root", "xc3511"),
    ("root", "vizxv"),
    ("root", "xmhdipc"),
    ("root", "888888"),
    ("root", "54321"),
    ("root", "juantech"),
    ("root", "anko"),
    ("root", "zlxx."),
    ("root", "7ujMko0vizxv"),
    ("root", "7ujMko0admin"),
    ("root", "system"),
    ("root", "ikwb"),
    ("root", "dreambox"),
    ("root", "realtek"),
    ("root", "1111"),
    ("root", "hi3518"),
    ("root", "klv123"),
    ("admin", "7ujMko0admin"),
    ("default", "OxhlwSG8"),      # Dahua "default" backdoor account
    ("888888", "888888"),
    ("666666", "666666"),
]

FTP_ANON = [
    ("anonymous", ""),
    ("anonymous", "anonymous@"),
    ("ftp", "ftp"),
]


def for_protocol(proto: str):
    """Return an ordered, de-duplicated credential list for a protocol."""
    proto = proto.lower()
    if proto == "ftp":
        combined = FTP_ANON + CAMERA_DEFAULTS
    elif proto in ("ssh", "telnet"):
        combined = CAMERA_DEFAULTS + IOT_BACKDOOR
    else:  # dvrip, rtsp, onvif, http
        combined = CAMERA_DEFAULTS
    seen, out = set(), []
    for c in combined:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out
