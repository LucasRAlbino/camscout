"""SSH probe — banner grab and (if paramiko is installed) default-cred check."""
from __future__ import annotations

from ..models import Finding, CredStatus
from .base import ProbeContext, creds_to_try
from ..utils import grab_banner

SSH_PORT = 22


def probe(ip, port, ctx: ProbeContext):
    banner = grab_banner(ip, port, ctx.timeout)
    if not banner.startswith("SSH-"):
        # still might be SSH on odd port; require the banner to be sure
        if "SSH" not in banner:
            return None
    f = Finding(protocol="ssh", port=port)
    f.banner = banner.splitlines()[0] if banner else ""
    f.product = f.banner

    try:
        import paramiko
    except ImportError:
        f.cred_status = CredStatus.UNKNOWN
        f.notes.append("paramiko not installed — banner only, creds not tested "
                       "(pip install paramiko)")
        return f

    import logging
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    f.cred_status = CredStatus.PROTECTED
    for user, pw in creds_to_try("ssh", ctx):
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            cli.connect(ip, port=port, username=user, password=pw,
                        timeout=ctx.timeout, allow_agent=False,
                        look_for_keys=False, banner_timeout=ctx.timeout)
            f.cred_status = CredStatus.DEFAULT
            f.credentials = (user, pw)
            f.notes.append(f"SSH login with default creds {user}:{pw or '<empty>'}")
            try:
                _, out, _ = cli.exec_command("id 2>/dev/null || whoami", timeout=ctx.timeout)
                who = out.read().decode("utf-8", "replace").strip()
                if who:
                    f.extra["id"] = who
            except Exception:
                pass
            cli.close()
            break
        except paramiko.AuthenticationException:
            pass
        except Exception:
            # transport error / not really SSH-auth capable
            pass
        finally:
            try:
                cli.close()
            except Exception:
                pass
    return f
