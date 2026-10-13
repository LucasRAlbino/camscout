"""Shared data structures used across scanner and protocol probes."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class CredStatus(str, Enum):
    UNKNOWN = "unknown"        # not tested / could not test
    DEFAULT = "default"        # logged in with a known default credential
    WEAK = "weak"              # logged in with a weak/guessed credential
    NO_AUTH = "no_auth"        # service exposes data with no auth at all
    ANONYMOUS = "anonymous"    # anonymous access allowed (e.g. FTP)
    PROTECTED = "protected"    # auth required and defaults did NOT work


# Ordering used to pick the "worst" (most interesting) status for a host.
_SEVERITY = {
    CredStatus.NO_AUTH: 5,
    CredStatus.DEFAULT: 4,
    CredStatus.ANONYMOUS: 3,
    CredStatus.WEAK: 3,
    CredStatus.PROTECTED: 1,
    CredStatus.UNKNOWN: 0,
}


def worst(statuses) -> CredStatus:
    best = CredStatus.UNKNOWN
    for s in statuses:
        if _SEVERITY.get(s, 0) > _SEVERITY.get(best, 0):
            best = s
    return best


@dataclass
class Finding:
    """One service found on one host."""
    protocol: str                       # dvrip, rtsp, onvif, http, ssh, telnet, ftp
    port: int
    cred_status: CredStatus = CredStatus.UNKNOWN
    credentials: tuple | None = None    # (user, password) that worked, if any
    product: str = ""                   # vendor / model / firmware banner
    banner: str = ""
    stream_urls: list = field(default_factory=list)   # playable video URLs
    snapshot: str | None = None         # local path to a captured frame, if any
    extra: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["cred_status"] = self.cred_status.value
        return d


@dataclass
class HostResult:
    ip: str
    open_ports: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    hostname: str = ""
    mac: str = ""
    vendor_hint: str = ""

    @property
    def cred_status(self) -> CredStatus:
        return worst(f.cred_status for f in self.findings)

    @property
    def has_stream(self) -> bool:
        return any(f.stream_urls for f in self.findings)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "mac": self.mac,
            "vendor_hint": self.vendor_hint,
            "open_ports": self.open_ports,
            "cred_status": self.cred_status.value,
            "has_stream": self.has_stream,
            "findings": [f.as_dict() for f in self.findings],
        }
