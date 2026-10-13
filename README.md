# camscout

Network scanner for **IP cameras, DVRs/NVRs and IoT devices**. It sweeps a
network, fingerprints the camera/IoT protocols it finds, **flags devices still
on default or weak credentials**, and **surfaces playable video streams** (with
an optional live snapshot). SSH / FTP / Telnet are checked too when present.

> ⚠️ **Authorized use only.** Run this against networks and devices you own or
> are explicitly permitted to test. Default-credential probing and stream access
> against third-party devices is illegal in most jurisdictions.

## Why

IP cameras ship with well-known default logins (`admin` / blank, `admin/12345`,
XiongMai `root/xc3511`, Dahua `admin/meinsm`, …) and expose several overlapping
services. camscout finds the devices, tells you which are still wide open, and
hands you a URL you can actually watch.

## Features

- **Host + port discovery** — threaded TCP connect scan (no root needed), plus
  **SSDP/UPnP** and **ONVIF WS-Discovery** broadcast probes that catch cameras
  even on non-standard ports.
- **Protocol fingerprinting & default-cred audit:**
  | Protocol | Port(s) | What it does |
  |----------|---------|--------------|
  | **DVRIP / Sofia** | 34567 | XiongMai & OEM DVR/IPC login, fingerprint, **live frame grab** |
  | **ONVIF** | 80/8000/8080 | `GetDeviceInformation` + `GetStreamUri`, WS-Security auth |
  | **RTSP** | 554 | OPTIONS/DESCRIBE, Basic+Digest auth, vendor stream paths |
  | **HTTP(S)** | 80/443/8080/8443… | web-UI vendor ID, snapshot/MJPEG endpoints |
  | **SSH** | 22 | banner + default creds (needs `paramiko`) |
  | **Telnet** | 23/2323 | raw-socket login, IoT backdoor creds |
  | **FTP** | 21 | anonymous + default creds, dir listing |
- **Video streaming focus** — reports directly playable stream URLs and can grab
  a still: DVRIP via `OPSNAP` (or a live H.264 keyframe decoded with ffmpeg when
  `OPSNAP` is disabled), HTTP/ONVIF/RTSP via snapshot endpoints or `ffmpeg`.
- **Reports** — colorized terminal summary highlighting at-risk devices, plus
  full `--json` output for pipelines.

## Install

Pure standard library; optional extras unlock more:

```bash
cd camscout
python3 -m pip install -r requirements.txt   # paramiko, for SSH cred testing
# external, for --open / --grab-frames and DVRIP live-frame decode:
sudo apt install ffmpeg            # ffplay + ffmpeg
```

Python 3.10+ (developed/tested on 3.14).

## Usage

```bash
# scan a subnet
python3 -m camscout 192.168.1.0/24

# a range or a single host
python3 -m camscout 192.168.1.10-50
python3 -m camscout 192.168.1.101

# save snapshots/frames of every camera found, and export JSON
python3 -m camscout 192.168.1.0/24 --snapshots ./shots --json scan.json

# open every open/default-cred stream in ffplay/VLC as they are found
python3 -m camscout 192.168.1.0/24 --open

# try your own credentials first, and grab a frame from each stream with ffmpeg
python3 -m camscout 10.0.0.0/24 --cred admin:mypass --grab-frames --snapshots ./shots
```

### Key options

| Option | Meaning |
|--------|---------|
| `-p, --ports`      | comma-separated ports (default: camera/IoT set) |
| `-t, --timeout`    | per-connection timeout (default 3s) |
| `--scan-timeout`   | port-scan connect timeout (default 1s) |
| `-w, --workers`    | scan concurrency (default 100) |
| `--max-creds`      | cap login attempts per service — **lockout safety** (default 8) |
| `--cred u:p`       | extra credential tried first (repeatable) |
| `--snapshots DIR`  | save captured frames/snapshots to DIR |
| `--grab-frames`    | use ffmpeg to grab a frame from each stream URL |
| `--open`           | launch open/default-cred streams in ffplay/VLC |
| `--no-discovery`   | skip SSDP/WS-Discovery broadcast |
| `--json FILE`      | write full machine-readable results |

## Termux / Android (scan-only)

`camscout-lite` is a stripped-down mode for phones: it only scans and reports
**which devices are vulnerable** (no auth / default creds / anonymous) and the
login that worked. No snapshots, no stream players, no ffmpeg — use whatever
viewer app you like afterwards.

```bash
pkg install git python
git clone https://github.com/LucasRAlbino/camscout && cd camscout
bash termux-install.sh

camscout-lite                     # auto-detects your Wi-Fi /24
camscout-lite 192.168.0.0/24      # explicit target
camscout-lite --all               # also list non-vulnerable devices
camscout-lite --json scan.json
```

SSH is banner-only unless `paramiko` is installed (`pkg install python-cryptography && pip install paramiko`).

## Output

```
[192.168.1.101]  IPC_XM210...  ports: 34567
   dvrip  :34567 [DEFAULT-CREDS]  IPC_XM210_X2-WR-T_S38 V5.03.R02...
          creds: admin:<empty>
          stream: dvrip://admin:@192.168.1.101:34567 (channel 0)
          snapshot: shots/192.168.1.101_dvrip.jpg

!!! 1 device(s) need attention (default creds / open stream):
  - 192.168.1.101  [DEFAULT-CREDS]  ->  dvrip://admin:@192.168.1.101:34567
```

Status tags: `NO-AUTH` / `DEFAULT-CREDS` / `ANON` (red-yellow, at risk),
`protected` (auth held), `unknown` (not tested).

## Layout

```
camscout/
  cli.py            orchestration + CLI
  lite.py           scan-only mode (Termux)
  netscan.py        port scan, SSDP, ONVIF WS-Discovery
  creds.py          default / IoT-backdoor credential lists
  models.py         Finding / HostResult data model
  report.py         terminal + JSON reporting
  stream.py         ffplay/VLC/ffmpeg helpers
  utils.py          sockets, HTTP Digest/Basic auth
  protocols/        one probe per protocol
    dvrip.py rtsp.py onvif.py http_cam.py ssh.py telnet.py ftp.py
```

## Extending

Add a protocol by dropping `protocols/<name>.py` exposing
`probe(ip, port, ctx) -> Finding | None`, register it in
`protocols/__init__.py`, and map its port(s) in `netscan.PORT_PROTOCOLS`.

## Notes & limits

- Credential lists are deliberately small (flag defaults, not brute force);
  `--max-creds` bounds attempts to avoid account lockouts.
- SSH cred testing needs `paramiko`; without it you get the banner only.
- DVRIP live-frame decode needs `ffmpeg`; otherwise the raw `.h264` is saved.
- TCP connect scan needs no privileges; it won't do SYN/UDP scanning.
