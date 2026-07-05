"""
scope.py — keeps the recursive expansion honest.

Because permutation/expansion rounds can generate hostnames you never typed
in yourself, every live host gets checked against an allowlist before any
active tool (nmap, ffuf, nuclei) touches it. Required reading for bug bounty
work anyway: staying inside the program's defined scope is usually a hard
rule of the program, not just good practice.
"""


def load_scope(path):
    with open(path) as f:
        return {line.strip().lower() for line in f if line.strip() and not line.startswith("#")}


def in_scope(hostname: str, scope: set) -> bool:
    hostname = hostname.lower().strip().rstrip("/")
    # strip protocol / path if a full URL slipped in
    for prefix in ("https://", "http://"):
        if hostname.startswith(prefix):
            hostname = hostname[len(prefix):]
    hostname = hostname.split("/")[0]
    return any(hostname == root or hostname.endswith("." + root) for root in scope)
