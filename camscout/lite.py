"""camscout-lite — scan-only mode for Termux / Android.

Finds camera/DVR/IoT devices and reports which ones are vulnerable (no auth,
default credentials, anonymous access). It never grabs snapshots, opens
streams or calls external tools — viewing is left to whatever app you use.

    python -m camscout.lite                 # auto-detect the Wi-Fi /24
    python -m camscout.lite 192.168.0.0/24
"""
from __future__ import annotations

import argparse
import ipaddress
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import __version__
from .cli import probe_host
from .models import CredStatus
from .netscan import expand_targets, scan_network, wsdiscovery, DEFAULT_PORTS
from .protocols.base import ProbeContext
from .report import to_json
from .utils import local_ip_for

VULNERABLE = {
    CredStatus.NO_AUTH: "no authentication",
    CredStatus.DEFAULT: "default credentials",
    CredStatus.ANONYMOUS: "anonymous access",
    CredStatus.WEAK: "weak credentials",
}

_RED, _YEL, _GRN, _DIM, _BOLD, _RST = ("\033[1;31m", "\033[1;33m", "\033[0;32m",
                                       "\033[0;90m", "\033[1m", "\033[0m")


def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="camscout-lite",
        description="Scan-only camscout for Termux: find cameras/IoT devices and "
                    "flag the vulnerable ones.")
    p.add_argument("target", nargs="?",
                   help="CIDR, range or IP (default: your Wi-Fi /24)")
    p.add_argument("-p", "--ports", help="comma-separated ports (default: camera set)")
    p.add_argument("-t", "--timeout", type=float, default=3.0,
                   help="per-connection timeout seconds (default 3)")
    p.add_argument("--scan-timeout", type=float, default=1.0,
                   help="port-scan connect timeout seconds (default 1)")
    p.add_argument("-w", "--workers", type=int, default=64,
                   help="concurrent scan workers (default 64)")
    p.add_argument("--max-creds", type=int, default=8,
                   help="max credential attempts per service (default 8)")
    p.add_argument("--cred", action="append", default=[], metavar="user:pass",
                   help="extra credential to try first (repeatable)")
    p.add_argument("-a", "--all", action="store_true",
                   help="also list devices that are not vulnerable")
    p.add_argument("--no-discovery", action="store_true",
                   help="skip ONVIF WS-Discovery broadcast")
    p.add_argument("--json", metavar="FILE", help="write full results as JSON")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("-V", "--version", action="version",
                   version=f"camscout-lite {__version__}")
    return p.parse_args(argv)


def default_target():
    ip = local_ip_for()
    if ip.startswith(("0.", "127.")):
        return None
    return str(ipaddress.ip_network(f"{ip}/24", strict=False))


def run(args):
    color = sys.stdout.isatty() and not args.no_color
    c = (lambda code, s: f"{code}{s}{_RST}") if color else (lambda code, s: s)
    log = lambda *a: print(*a, file=sys.stderr)

    target = args.target or default_target()
    if not target:
        log("error: could not detect the local network (is Wi-Fi on?). "
            "Pass a target, e.g. camscout-lite 192.168.0.0/24")
        return 2
    ports = [int(x) for x in args.ports.split(",")] if args.ports else DEFAULT_PORTS
    targets = expand_targets(target)
    log(f"[*] camscout-lite {__version__} — {target} "
        f"({len(targets)} host(s), {len(ports)} ports)")

    onvif_xaddrs = {}
    if not args.no_discovery:
        try:
            onvif_xaddrs = {ip: info.get("xaddrs", [])
                            for ip, info in wsdiscovery(timeout=3.0).items()}
        except OSError:
            pass

    log("[*] port scanning...")
    open_map = scan_network(targets, ports, timeout=args.scan_timeout,
                            workers=args.workers)
    for ip in onvif_xaddrs:
        open_map.setdefault(ip, [80])
    log(f"[*] {len(open_map)} host(s) with open ports; checking...")

    creds = [tuple(x.partition(":")[::2]) for x in args.cred]
    ctx = ProbeContext(timeout=args.timeout, max_creds=args.max_creds,
                       snapshot_dir=None, local_ip=local_ip_for(),
                       extra_creds=creds, onvif_xaddrs=onvif_xaddrs)
    quiet = lambda *a: None
    hosts = []
    with ThreadPoolExecutor(max_workers=min(args.workers, 32)) as ex:
        futs = [ex.submit(probe_host, ip, op, ctx, quiet)
                for ip, op in open_map.items()]
        for fut in as_completed(futs):
            hr = fut.result()
            if hr.findings:
                hosts.append(hr)

    hosts.sort(key=lambda h: ipaddress.ip_address(h.ip))
    vuln = [h for h in hosts if h.cred_status in VULNERABLE]

    print()
    print(c(_BOLD, f"=== {len(hosts)} device(s) found, {len(vuln)} vulnerable ==="))
    for h in (hosts if args.all else vuln):
        is_vuln = h.cred_status in VULNERABLE
        name = h.vendor_hint or h.hostname or ""
        print(f"\n{c(_RED if is_vuln else _GRN, h.ip)}  {name}".rstrip())
        for f in h.findings:
            reason = VULNERABLE.get(f.cred_status)
            if not reason and not args.all:
                continue
            tag = (c(_RED if f.cred_status in (CredStatus.NO_AUTH, CredStatus.DEFAULT)
                     else _YEL, reason.upper()) if reason
                   else c(_DIM, f.cred_status.value))
            print(f"  {f.protocol:<6} port {f.port:<5}  {tag}")
            if f.credentials:
                u, pw = f.credentials
                print(f"         login: {u} / {pw or '(empty)'}")
    if not vuln:
        print("\nno vulnerable devices found" +
              ("" if args.all else " (use --all to list every device)"))
    print()

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(to_json(hosts))
        log(f"[*] JSON written to {args.json}")
    return 0


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        return run(args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
