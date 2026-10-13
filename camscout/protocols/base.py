"""Common interface for protocol probes."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ProbeContext:
    timeout: float = 3.0
    max_creds: int = 8          # cap login attempts per service (lockout safety)
    snapshot_dir: str | None = None
    local_ip: str = "0.0.0.0"
    extra_creds: list = field(default_factory=list)   # user-supplied (u, p) pairs
    onvif_xaddrs: dict = field(default_factory=dict)   # ip -> [service urls]


def creds_to_try(proto: str, ctx: ProbeContext):
    from ..creds import for_protocol
    base = list(ctx.extra_creds) + for_protocol(proto)
    seen, out = set(), []
    for c in base:
        if c not in seen:
            seen.add(c); out.append(c)
    return out[: ctx.max_creds]
