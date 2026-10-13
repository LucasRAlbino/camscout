"""camscout command-line interface."""
from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import __version__
from .models import HostResult, CredStatus
from .netscan import (expand_targets, scan_network, ssdp_discover, wsdiscovery,
                      PORT_PROTOCOLS, DEFAULT_PORTS)
from .protocols import get as get_probe
from .protocols.base import ProbeContext
from .report import print_report, to_json
from .utils import reverse_dns, local_ip_for


BANNER = r"""
  ___ __ _ _ __ ___  ___  ___ ___  _   _| |_
 / __/ _` | '_ ` _ \/ __|/ __/ _ \| | | | __|
| (_| (_| | | | | | \__ \ (_| (_) | |_| | |_
 \___\__,_|_| |_| |_|___/\___\___/ \__,_|\__|  v%s
 IP camera / DVR / IoT discovery + default-cred audit
""" % __version__


def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="camscout",
        description="Scan a network for IP cameras/DVRs/IoT devices, flag default "
                    "credentials and surface video streams.")
    p.add_argument("target", nargs="?",
                   help="CIDR (192.168.1.0/24), range (192.168.1.10-50), IP or host")
    p.add_argument("-p", "--ports", help="comma-separated ports (default: camera set)")
    p.add_argument("-t", "--timeout", type=float, default=3.0,
                   help="per-connection timeout seconds (default 3)")
    p.add_argument("--scan-timeout", type=float, default=1.0,
                   help="port-scan connect timeout seconds (default 1)")
    p.add_argument("-w", "--workers", type=int, default=100,
                   help="concurrent scan workers (default 100)")
    p.add_argument("--max-creds", type=int, default=8,
                   help="max credential attempts per service (default 8)")
    p.add_argument("--cred", action="append", default=[], metavar="user:pass",
                   help="extra credential to try first (repeatable)")
    p.add_argument("--snapshots", metavar="DIR",
                   help="save captured frames/snapshots into DIR")
    p.add_argument("--grab-frames", action="store_true",
                   help="use ffmpeg to grab a frame from each stream found")
    p.add_argument("--open", dest="open_streams", action="store_true",
                   help="open each default-cred/open stream in ffplay/VLC")
    p.add_argument("--win-size", default="960x540", metavar="WxH",
                   help="viewer window size for --open (default 960x540; "
                        "'full' or '0' = native size)")
    p.add_argument("--no-discovery", action="store_true",
                   help="skip SSDP/WS-Discovery broadcast probing")
    p.add_argument("--json", metavar="FILE", help="write full results as JSON")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("-q", "--quiet", action="store_true", help="less chatter")
    p.add_argument("-V", "--version", action="version",
                   version=f"camscout {__version__}")
    return p.parse_args(argv)


def _parse_creds(items):
    out = []
    for it in items:
        u, _, pw = it.partition(":")
        out.append((u, pw))
    return out


def probe_host(ip, open_ports, ctx, log):
    hr = HostResult(ip=ip, open_ports=sorted(open_ports))
    hr.hostname = reverse_dns(ip)
    scheduled = []
    for port in open_ports:
        for proto in PORT_PROTOCOLS.get(port, []):
            fn = get_probe(proto)
            if fn:
                scheduled.append((proto, port, fn))
    # ONVIF may live on a port we found via discovery even if not in map
    for xa in ctx.onvif_xaddrs.get(ip, []):
        if not any(pr == "onvif" for pr, _, _ in scheduled):
            scheduled.append(("onvif", 80, get_probe("onvif")))
            break

    for proto, port, fn in scheduled:
        try:
            f = fn(ip, port, ctx)
        except Exception as e:
            log(f"   ! {ip}:{port} {proto} probe error: {e}")
            f = None
        if f:
            hr.findings.append(f)
            if not f.product and f.protocol in ("dvrip", "onvif"):
                hr.vendor_hint = hr.vendor_hint or f.protocol
            if f.product:
                hr.vendor_hint = f.product
    return hr


def run(args):
    log = (lambda *a: None) if args.quiet else (lambda *a: print(*a, file=sys.stderr))
    if not args.quiet:
        print(BANNER, file=sys.stderr)
    if not args.target:
        print("error: no target given (e.g. camscout 192.168.1.0/24)", file=sys.stderr)
        return 2

    ports = ([int(x) for x in args.ports.split(",")] if args.ports else DEFAULT_PORTS)
    targets = expand_targets(args.target)
    log(f"[*] targets: {len(targets)} host(s); ports: {len(ports)}")

    onvif_xaddrs = {}
    if not args.no_discovery:
        log("[*] broadcast discovery (SSDP + ONVIF WS-Discovery)...")
        try:
            wsd = wsdiscovery(timeout=3.0)
            for ip, info in wsd.items():
                onvif_xaddrs[ip] = info.get("xaddrs", [])
            if wsd:
                log(f"    ONVIF WS-Discovery: {len(wsd)} device(s)")
            ssdp = ssdp_discover(timeout=3.0)
            if ssdp:
                log(f"    SSDP/UPnP: {len(ssdp)} device(s)")
        except OSError as e:
            log(f"    discovery skipped: {e}")

    log("[*] port scanning...")
    open_map = scan_network(targets, ports, timeout=args.scan_timeout,
                            workers=args.workers)
    # ensure discovered ONVIF hosts get probed even if scan missed them
    for ip in onvif_xaddrs:
        open_map.setdefault(ip, [80])
    log(f"[*] {len(open_map)} host(s) with open ports; fingerprinting...")

    ctx = ProbeContext(timeout=args.timeout, max_creds=args.max_creds,
                       snapshot_dir=args.snapshots, local_ip=local_ip_for(),
                       extra_creds=_parse_creds(args.cred),
                       onvif_xaddrs=onvif_xaddrs)

    hosts = []
    with ThreadPoolExecutor(max_workers=min(args.workers, 40)) as ex:
        futs = {ex.submit(probe_host, ip, op, ctx, log): ip
                for ip, op in open_map.items()}
        for fut in as_completed(futs):
            hr = fut.result()
            if hr.findings:
                hosts.append(hr)
                _live_line(hr, log)

    print_report(hosts, color=not args.no_color)

    if args.grab_frames or args.open_streams:
        _handle_streams(hosts, args, log)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(to_json(hosts))
        log(f"[*] JSON written to {args.json}")
    return 0


def _live_line(hr, log):
    tag = hr.cred_status.value
    streams = [u for f in hr.findings for u in f.stream_urls]
    protos = ",".join(sorted({f.protocol for f in hr.findings}))
    extra = f" stream:{streams[0]}" if streams else ""
    log(f"    [+] {hr.ip:<15} {protos:<20} {tag}{extra}")


def _parse_win_size(spec):
    spec = (spec or "").strip().lower()
    if spec in ("", "full", "0", "native", "none"):
        return None
    try:
        w, _, h = spec.partition("x")
        return (int(w), int(h))
    except ValueError:
        return None


def _handle_streams(hosts, args, log):
    from . import stream
    from .protocols import dvrip as dvrip_mod
    avail = stream.players_available()
    win = _parse_win_size(getattr(args, "win_size", None))
    procs = []
    openable = (CredStatus.DEFAULT, CredStatus.NO_AUTH, CredStatus.ANONYMOUS)
    for h in hosts:
        for f in h.findings:
            # DVRIP is proprietary: pipe the live H.264 into ffplay directly.
            if (f.protocol == "dvrip" and args.open_streams
                    and f.cred_status in openable):
                p = dvrip_mod.open_live(h.ip, f.port, f.credentials,
                                        timeout=args.timeout, win_size=win)
                if p:
                    procs.append(p)
                    log(f"    [open] DVRIP live view {h.ip}:{f.port} (ffplay)")
                else:
                    log(f"    [open] could not start DVRIP live view for {h.ip} "
                        f"(need ffplay: apt install ffmpeg)")
            for url in f.stream_urls:
                if url.startswith(("rtsp", "http")):
                    if args.grab_frames and avail["ffmpeg"] and args.snapshots:
                        import os
                        out = os.path.join(args.snapshots,
                                           f"{h.ip}_{f.protocol}_frame.jpg")
                        if stream.grab_frame(url, out):
                            f.snapshot = out
                            log(f"    [frame] {h.ip} -> {out}")
                    if args.open_streams and f.cred_status in openable:
                        p = stream.open_stream(url, win_size=win)
                        if p:
                            procs.append(p)
                            log(f"    [open] {url}")
                        else:
                            log("    [open] no player found (apt install ffmpeg vlc)")
    if procs and args.open_streams:
        log(f"[*] {len(procs)} viewer(s) open — close the ffplay/VLC window(s) to exit")
        for p in procs:
            try:
                p.wait()
            except KeyboardInterrupt:
                break


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        return run(args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
