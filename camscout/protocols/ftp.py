"""FTP probe — banner, anonymous access and default-cred check (ftplib)."""
from __future__ import annotations

import ftplib

from ..models import Finding, CredStatus
from .base import ProbeContext, creds_to_try

FTP_PORT = 21


def probe(ip, port, ctx: ProbeContext):
    f = Finding(protocol="ftp", port=port)
    try:
        ftp = ftplib.FTP()
        banner = ftp.connect(ip, port, timeout=ctx.timeout)
        f.banner = banner.strip()
        ftp.close()
    except (ftplib.all_errors) as e:  # noqa
        return None
    except OSError:
        return None

    f.notes.append("FTP service")
    f.cred_status = CredStatus.PROTECTED
    for user, pw in creds_to_try("ftp", ctx):
        try:
            ftp = ftplib.FTP()
            ftp.connect(ip, port, timeout=ctx.timeout)
            ftp.login(user, pw)
            listing = []
            try:
                listing = ftp.nlst()[:15]
            except ftplib.all_errors:
                pass
            ftp.quit()
            if user.lower() == "anonymous":
                f.cred_status = CredStatus.ANONYMOUS
                f.notes.append("anonymous FTP allowed")
            else:
                f.cred_status = CredStatus.DEFAULT
                f.notes.append(f"FTP login with default creds {user}:{pw or '<empty>'}")
            f.credentials = (user, pw)
            if listing:
                f.extra["listing"] = listing
            break
        except ftplib.error_perm:
            continue
        except (ftplib.all_errors, OSError):
            continue
    return f
