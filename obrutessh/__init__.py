#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
#  Tool      : OBruteSSH — SSH Credential Audit Suite
#  Category  : OAttack / Offensive Security
#  Purpose   : Professional multi-mode SSH security audit framework with
#              adaptive threading, smart rate-limiting, CIDR/range support,
#              banner fingerprinting, custom post-auth command editor,
#              session replay, credential deduplication, and multi-format export
#  Developer : khaled.s.haddad
#  Website   : owlsec.org
#  Version   : v1.0
#  Year      : 2026
# ╠══════════════════════════════════════════════════════════════════════════╣
#  Modes     : Wordlist brute-force (user + password lists)
#              Single credential test
#              Key-based auth (.pem / id_rsa / ed25519 / ecdsa)
#              Credential stuffing (user:pass list)
#              Port pre-scan (SSH alive check)
#              Post-auth interactive command runner
#  Advanced  : CIDR / IP-range expansion
#              Smart pre-scan cache  (per host, thread-safe)
#              Duplicate credential skip
#              Rate-limit / delay between attempts
#              Retry on transient errors
#              Session notes & tagging
#              Result search / filter
#              In-GUI custom post-auth command editor
#              ETA + speed (attempts/sec) display
#  Export    : CSV · JSON · TXT · HTML report
#  Requires  : pip install paramiko
#  AUTHORISED SECURITY TESTING USE ONLY
# ╚══════════════════════════════════════════════════════════════════════════╝

from .entry_point import main
