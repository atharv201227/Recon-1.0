"""
tool_wrappers.py — thin, defensive wrappers around each CLI tool.

Design choices:
- Every wrapper checks `is_installed()` first and returns an empty result
  instead of crashing if a tool isn't on this box. That way the pipeline
  degrades gracefully instead of dying because you don't have arjun installed.
- Non-zero exit codes are NOT treated as fatal — a lot of these tools
  (nmap, nuclei, httpx) exit non-zero on partial results, timeouts on a
  handful of hosts, etc. We still want whatever they did manage to find.
- Every call has a timeout so one hung host can't stall the whole round.
"""

import shutil
import shlex
import subprocess
from pathlib import Path

TMP_DIR = Path("/tmp/reconloop")
TMP_DIR.mkdir(parents=True, exist_ok=True)


def is_installed(binary: str) -> bool:
    return shutil.which(binary) is not None


def _run(cmd: str, timeout: int = 600) -> str:
    try:
        result = subprocess.run(
            shlex.split(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.stdout or ""
    except subprocess.TimeoutExpired:
        print(f"[!] timed out ({timeout}s): {cmd}")
        return ""
    except FileNotFoundError:
        print(f"[!] binary not found: {cmd.split()[0]}")
        return ""


def _lines(out: str) -> set:
    return {line.strip() for line in out.splitlines() if line.strip()}


def _write_tmp(name: str, items) -> Path:
    p = TMP_DIR / name
    p.write_text("\n".join(items))
    return p


# ---------------- subdomain enumeration ----------------

def run_amass(domain: str, timeout: int = 900) -> set:
    if not is_installed("amass"):
        return set()
    return _lines(_run(f"amass enum -passive -d {domain}", timeout))


def run_subfinder(domain: str, timeout: int = 300) -> set:
    if not is_installed("subfinder"):
        return set()
    return _lines(_run(f"subfinder -d {domain} -silent", timeout))


def run_assetfinder(domain: str, timeout: int = 300) -> set:
    if not is_installed("assetfinder"):
        return set()
    return _lines(_run(f"assetfinder --subs-only {domain}", timeout))


def run_dnsgen(known_subdomains: set, timeout: int = 180) -> set:
    """Generates plausible new subdomains from ones already found.
    This is the piece that makes later rounds smarter than round 1 —
    it mutates real discovered names instead of guessing blind."""
    if not is_installed("dnsgen") or not known_subdomains:
        return set()
    seed = _write_tmp("seed.txt", known_subdomains)
    return _lines(_run(f"dnsgen {seed}", timeout))


# ---------------- live host probing ----------------

def run_httpx(hosts: set, timeout: int = 300) -> set:
    if not is_installed("httpx") or not hosts:
        return set()
    hosts_file = _write_tmp("hosts.txt", hosts)
    return _lines(_run(f"httpx -l {hosts_file} -silent", timeout))


# ---------------- port scanning ----------------

def run_nmap(host: str, ports: str, timing: str, timeout: int = 600) -> str:
    if not is_installed("nmap"):
        return ""
    port_flag = {
        "top-100": "--top-ports 100",
        "top-1000": "--top-ports 1000",
        "top-5000": "--top-ports 5000",
    }.get(ports, f"-p {ports}")
    return _run(f"nmap -{timing} {port_flag} -oG - {host}", timeout)


# ---------------- crawling / endpoint discovery ----------------

def run_katana(url: str, depth: int, timeout: int = 300) -> set:
    if not is_installed("katana"):
        return set()
    return _lines(_run(f"katana -u {url} -d {depth} -silent", timeout))


def run_gau(domain: str, timeout: int = 300) -> set:
    if not is_installed("gau"):
        return set()
    return _lines(_run(f"gau {domain}", timeout))


# ---------------- parameter discovery ----------------

def run_arjun(url: str, timeout: int = 180) -> set:
    if not is_installed("arjun"):
        return set()
    return _lines(_run(f"arjun -u {url} -oT /dev/stdout", timeout))


# ---------------- directory fuzzing ----------------

WORDLISTS = {
    "small": "/usr/share/wordlists/dirb/common.txt",
    "medium": "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "large": "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt",
}


def run_ffuf(url: str, wordlist_size: str, timeout: int = 600) -> set:
    if not is_installed("ffuf"):
        return set()
    wordlist = WORDLISTS.get(wordlist_size, WORDLISTS["small"])
    if not Path(wordlist).exists():
        return set()
    out = _run(f"ffuf -u {url}/FUZZ -w {wordlist} -mc 200,301,302,403 -s", timeout)
    return _lines(out)


# ---------------- vulnerability scanning ----------------

def run_nuclei(urls: set, severities: list, timeout: int = 900) -> str:
    if not is_installed("nuclei") or not urls:
        return ""
    urls_file = _write_tmp("urls.txt", urls)
    sev = ",".join(severities)
    return _run(f"nuclei -l {urls_file} -severity {sev} -silent", timeout)


# ---------------- secret scanning ----------------

def run_gitleaks(path: str, timeout: int = 300) -> str:
    if not is_installed("gitleaks"):
        return ""
    return _run(f"gitleaks detect --source {path} --no-git -v", timeout)


# ---------------- screenshots ----------------

def run_gowitness(urls_file: Path, out_dir: Path, timeout: int = 600):
    if not is_installed("gowitness"):
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    _run(f"gowitness file -f {urls_file} -P {out_dir}", timeout)
