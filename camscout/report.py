"""Human-readable and JSON reporting for scan results."""
from __future__ import annotations

import json

from .models import CredStatus

# ANSI colors (disabled automatically when not a TTY)
_C = {
    CredStatus.NO_AUTH: "\033[1;31m",     # bright red
    CredStatus.DEFAULT: "\033[1;31m",     # bright red
    CredStatus.ANONYMOUS: "\033[1;33m",   # yellow
    CredStatus.WEAK: "\033[1;33m",
    CredStatus.PROTECTED: "\033[0;32m",   # green
    CredStatus.UNKNOWN: "\033[0;90m",     # grey
}
_RESET = "\033[0m"
_BOLD = "\033[1m"

_LABEL = {
    CredStatus.NO_AUTH: "NO-AUTH",
    CredStatus.DEFAULT: "DEFAULT-CREDS",
    CredStatus.ANONYMOUS: "ANON",
    CredStatus.WEAK: "WEAK",
    CredStatus.PROTECTED: "protected",
    CredStatus.UNKNOWN: "unknown",
}


def _use_color(force=False):
    import sys
    return force or sys.stdout.isatty()


def print_report(hosts, color=None):
    color = _use_color() if color is None else color

    def col(status, text):
        if not color:
            return text
        return f"{_C.get(status, '')}{text}{_RESET}"

    alerts = [h for h in hosts if h.cred_status in
              (CredStatus.DEFAULT, CredStatus.NO_AUTH, CredStatus.ANONYMOUS)]

    print()
    print(f"{_BOLD if color else ''}=== camscout results: "
          f"{len(hosts)} device(s), {len(alerts)} with default/open access ==="
          f"{_RESET if color else ''}")
    for h in sorted(hosts, key=lambda x: tuple(int(o) for o in x.ip.split(".")
                                               if o.isdigit()) or (0,)):
        head = f"\n[{h.ip}]"
        if h.hostname:
            head += f" ({h.hostname})"
        if h.vendor_hint:
            head += f"  {h.vendor_hint}"
        head += f"  ports: {','.join(map(str, h.open_ports))}"
        print(head)
        for f in h.findings:
            tag = col(f.cred_status, f"[{_LABEL[f.cred_status]}]")
            line = f"   {f.protocol:<6} :{f.port:<5} {tag}"
            if f.product:
                line += f"  {f.product}"
            elif f.banner:
                line += f"  {f.banner[:50]}"
            print(line)
            if f.credentials:
                u, p = f.credentials
                print(f"          creds: {u}:{p or '<empty>'}")
            for url in f.stream_urls:
                print(f"          stream: {url}")
            if f.snapshot:
                print(f"          snapshot: {f.snapshot}")
            if f.extra.get("id"):
                print(f"          exec:  {f.extra['id']}")
            for n in f.notes:
                if "default creds" in n or "without auth" in n or "anonymous" in n:
                    print(f"          note:  {n}")

    if alerts:
        print(f"\n{_BOLD if color else ''}!!! {len(alerts)} device(s) need "
              f"attention (default creds / open stream):{_RESET if color else ''}")
        for h in alerts:
            streams = [u for f in h.findings for u in f.stream_urls]
            s = f"  - {h.ip}  [{_LABEL[h.cred_status]}]"
            if streams:
                s += f"  ->  {streams[0]}"
            print(col(h.cred_status, s) if color else s)
    print()


def to_json(hosts) -> str:
    return json.dumps([h.as_dict() for h in hosts], indent=2, ensure_ascii=False)
