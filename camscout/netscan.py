"""Host discovery and TCP port scanning (no root / raw sockets required)."""
from __future__ import annotations

import ipaddress
import re
import socket
import struct
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed

from .utils import tcp_connect, local_ip_for

# Ports worth probing for camera / DVR / IoT services.
# port -> list of candidate protocol probes to run.
PORT_PROTOCOLS = {
    21:    ["ftp"],
    22:    ["ssh"],
    23:    ["telnet"],
    2323:  ["telnet"],
    80:    ["http", "onvif"],
    81:    ["http"],
    443:   ["http"],
    554:   ["rtsp"],
    8000:  ["http", "onvif"],
    8080:  ["http", "onvif"],
    8081:  ["http"],
    8443:  ["http"],
    8899:  ["http"],
    9000:  ["http"],
    34567: ["dvrip"],
    37777: ["dahua"],   # Dahua private port (probed via http/onvif fallback)
    5000:  ["http"],
}

DEFAULT_PORTS = sorted(PORT_PROTOCOLS.keys())


def expand_targets(spec: str):
    """Expand '192.168.1.0/24', '192.168.1.10-50', a single IP or hostname."""
    spec = spec.strip()
    if "/" in spec:
        net = ipaddress.ip_network(spec, strict=False)
        return [str(h) for h in net.hosts()]
    if "-" in spec and spec.count(".") == 3:
        base, _, last = spec.rpartition(".")
        lo, _, hi = last.partition("-")
        return [f"{base}.{i}" for i in range(int(lo), int(hi) + 1)]
    try:
        return [socket.gethostbyname(spec)]
    except socket.gaierror:
        return [spec]


def scan_host_ports(ip: str, ports, timeout: float) -> list:
    open_ports = []
    for p in ports:
        if tcp_connect(ip, p, timeout):
            open_ports.append(p)
    return open_ports


def scan_network(targets, ports=None, timeout=1.0, workers=100):
    """Return {ip: [open_ports]} for hosts with at least one open port."""
    ports = ports or DEFAULT_PORTS
    results = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(scan_host_ports, ip, ports, timeout): ip for ip in targets}
        for fut in as_completed(futs):
            ip = futs[fut]
            try:
                op = fut.result()
            except Exception:
                op = []
            if op:
                results[ip] = op
    return results


# ---------------------------------------------------------------------------
# Broadcast discovery — catches devices even when on non-standard ports.
# ---------------------------------------------------------------------------
def ssdp_discover(timeout=3.0):
    """UPnP/SSDP M-SEARCH. Returns {ip: {server, location, st}}."""
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode()
    found = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(timeout)
    try:
        s.sendto(msg, ("239.255.255.250", 1900))
        while True:
            try:
                data, addr = s.recvfrom(65535)
            except socket.timeout:
                break
            text = data.decode("latin-1", "replace")
            ip = addr[0]
            info = found.setdefault(ip, {})
            for line in text.split("\r\n"):
                k, _, v = line.partition(":")
                k = k.strip().lower()
                if k in ("server", "location", "st", "usn"):
                    info[k] = v.strip()
    except OSError:
        pass
    finally:
        s.close()
    return found


def wsdiscovery(timeout=3.0):
    """ONVIF WS-Discovery Probe (SOAP over UDP multicast 239.255.255.250:3702).

    Returns {ip: {xaddrs, types}} for devices that answer. XAddrs is the
    ONVIF service URL used later by the onvif probe.
    """
    msg_id = uuid.uuid4()
    probe = f"""<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
 xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
 <e:Header>
  <w:MessageID>uuid:{msg_id}</w:MessageID>
  <w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
  <w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
 </e:Header>
 <e:Body>
  <d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe>
 </e:Body>
</e:Envelope>""".encode()

    found = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    try:
        s.bind((local_ip_for(), 0))
    except OSError:
        pass
    s.settimeout(timeout)
    try:
        s.sendto(probe, ("239.255.255.250", 3702))
        while True:
            try:
                data, addr = s.recvfrom(65535)
            except socket.timeout:
                break
            text = data.decode("utf-8", "replace")
            xaddrs = re.findall(r"<[^>]*XAddrs>([^<]+)<", text)
            types = re.findall(r"<[^>]*Types>([^<]+)<", text)
            found[addr[0]] = {
                "xaddrs": xaddrs[0].split() if xaddrs else [],
                "types": types[0] if types else "",
            }
    except OSError:
        pass
    finally:
        s.close()
    return found
