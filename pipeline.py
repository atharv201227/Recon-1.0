"""
pipeline.py — the "tools coordinate with each other" layer.

Each stage pulls its input from the shared StateStore (built up by earlier
stages in this same run) and writes its output back into it. Independent
stages (the three subdomain enumerators) run concurrently; dependent
stages run in sequence because each genuinely needs the previous one's
output — e.g. nmap needs httpx's live-host list, nuclei needs katana's
crawled endpoints.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed

import tool_wrappers as tw


def stage_subdomain_enum(domain, state):
    results = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = {
            ex.submit(tw.run_amass, domain): "amass",
            ex.submit(tw.run_subfinder, domain): "subfinder",
            ex.submit(tw.run_assetfinder, domain): "assetfinder",
        }
        for fut in as_completed(futures):
            source = futures[fut]
            try:
                for sub in fut.result():
                    results[sub] = {"source": source}
            except Exception as e:
                print(f"[!] {source} failed: {e}")
    return state.merge("subdomains", results)


def stage_permutation_expansion(state):
    """Generates candidate subdomains from everything found so far and
    verifies which ones actually resolve. This is what catches names the
    passive enumerators missed."""
    known = set(state.get_keys("subdomains"))
    candidates = tw.run_dnsgen(known)
    live = tw.run_httpx(candidates)
    results = {h: {"source": "dnsgen+httpx"} for h in live}
    return state.merge("subdomains", results)


def stage_live_host_probe(state):
    hosts = set(state.get_keys("subdomains"))
    live = tw.run_httpx(hosts)
    results = {h: {"source": "httpx"} for h in live}
    return state.merge("live_hosts", results)


def stage_port_scan(state, profile):
    scanned = []
    for host in state.get_keys("live_hosts"):
        out = tw.run_nmap(host, profile.nmap_ports, profile.nmap_timing)
        if out:
            state.data.setdefault("open_ports", {})[host] = {"raw": out}
            scanned.append(host)
    return scanned


def stage_crawl(state, profile):
    results = {}
    for host in state.get_keys("live_hosts"):
        for url in tw.run_katana(host, profile.crawl_depth):
            results[url] = {"source": "katana"}
        for url in tw.run_gau(host):
            results[url] = {"source": "gau"}
    return state.merge("endpoints", results)


def stage_dir_fuzz(state, profile):
    if not profile.do_dir_fuzz:
        return []
    results = {}
    for host in state.get_keys("live_hosts"):
        for path in tw.run_ffuf(host, profile.ffuf_wordlist_size):
            results[f"{host.rstrip('/')}/{path}"] = {"source": "ffuf"}
    return state.merge("endpoints", results)


def stage_param_discovery(state, cap: int = 50):
    """Capped on purpose — arjun is slow, no reason to hit every endpoint
    if you've crawled hundreds of them."""
    results = {}
    for url in list(state.get_keys("endpoints"))[:cap]:
        for param in tw.run_arjun(url):
            results[f"{url}?{param}"] = {"source": "arjun"}
    return state.merge("params", results)


def stage_vuln_scan(state, profile):
    urls = set(state.get_keys("endpoints")) | set(state.get_keys("live_hosts"))
    out = tw.run_nuclei(urls, profile.nuclei_severity)
    findings = {line.strip(): {"source": "nuclei"} for line in out.splitlines() if line.strip()}
    return state.merge("vulns", findings)
