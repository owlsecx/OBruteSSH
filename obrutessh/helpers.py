from __future__ import annotations
from .deps import HAVE_PARAMIKO, List, Optional, Set, ipaddress, paramiko, re
from .constants import BANNER_SIGS

# ══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def expand_targets(text: str) -> List[str]:
    """Expand IPs, CIDRs, ranges (192.168.1.1-50) and hostnames."""
    hosts: List[str] = []
    seen:  Set[str]  = set()

    def add(h: str):
        h = h.strip()
        if h and h not in seen:
            seen.add(h)
            hosts.append(h)

    for raw in text.splitlines():
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        # CIDR
        if "/" in raw:
            try:
                net = ipaddress.ip_network(raw, strict=False)
                # /31 and /32: hosts() is empty — include network addresses
                addrs = list(net.hosts())
                if not addrs:
                    addrs = list(net)
                for ip in addrs:
                    add(str(ip))
                continue
            except ValueError:
                pass
        # Range: 192.168.1.1-50 or 192.168.1.1-192.168.1.50
        if re.match(r"^\d+\.\d+\.\d+\.\d+-\d+", raw):
            try:
                parts = raw.split("-")
                base  = parts[0]
                end   = parts[1]
                prefix = ".".join(base.split(".")[:3])
                s_oct  = int(base.split(".")[-1])
                e_oct  = int(end) if "." not in end else int(end.split(".")[-1])
                for i in range(s_oct, e_oct + 1):
                    add(f"{prefix}.{i}")
                continue
            except (ValueError, IndexError):
                pass
        add(raw)
    return hosts


def fingerprint_banner(banner_str: str) -> str:
    if not banner_str:
        return ""
    for name, pat in BANNER_SIGS.items():
        m = pat.search(banner_str)
        if m:
            ver = m.group(1) if m.lastindex else ""
            return f"{name} {ver}".strip()
    return banner_str[:60]


def _load_private_key(key_path: str, passphrase: Optional[str] = None):
    """Load RSA / Ed25519 / ECDSA / (optional) DSS private key."""
    if not HAVE_PARAMIKO:
        return None
    pp = passphrase if passphrase else None
    klasses = [paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey]
    # DSSKey removed in some newer paramiko builds
    dss = getattr(paramiko, "DSSKey", None)
    if dss is not None:
        klasses.append(dss)
    for klass in klasses:
        try:
            return klass.from_private_key_file(key_path, password=pp)
        except Exception:
            continue
    return None
