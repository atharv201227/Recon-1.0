#!/usr/bin/env python3
"""
main.py — ReconLoop entrypoint. Single pass, no round loop.

Usage:
    python3 main.py example.com --scope-file scope.txt
    python3 main.py example.com --scope-file scope.txt --intensity aggressive

Runs the full chain once:
  1. enumerate subdomains (amass + subfinder + assetfinder, in parallel)
  2. probe which ones are live (httpx)
  3. expand via permutation of everything found so far (dnsgen + httpx) — skipped at "light"
  4. enforce scope allowlist before anything active happens
  5. port scan live hosts (nmap)
  6. crawl for endpoints (katana + gau)
  7. fuzz directories (ffuf) — skipped at "light"
  8. discover params on found endpoints (arjun)
  9. vuln scan everything (nuclei)
  10. save state, optional AI summary

Every stage still reads from and writes to one shared state — that
coordination between tools didn't change, just the "run it 50 times"
wrapper around it.
"""

import argparse
from pathlib import Path

from state_store import StateStore
from config import get_profile, PROFILES
from scope import load_scope, in_scope
import pipeline as pl
from ai_coordinator import summarize_run


def main():
    parser = argparse.ArgumentParser(description="ReconLoop — coordinated recon pipeline")
    parser.add_argument("domain", help="Root target domain, e.g. example.com")
    parser.add_argument("--scope-file", default=None,
                         help="File with allowed root domains (one per line). "
                              "If omitted, only the target domain itself is in scope.")
    parser.add_argument("--out", default="./reconloop_output", help="Output directory")
    parser.add_argument("--intensity", default="max", choices=list(PROFILES),
                         help="How hard to hit it: light, active, aggressive, or max (default: max)")
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    state = StateStore(out_dir / "state.json")

    scope = load_scope(args.scope_file) if args.scope_file else {args.domain.lower()}
    profile = get_profile(args.intensity)

    print(f"=== ReconLoop — {args.domain} — intensity: {profile.label} ===")

    state.merge("subdomains", {args.domain: {"source": "seed"}})

    new_subs = pl.stage_subdomain_enum(args.domain, state)
    new_subs += pl.stage_live_host_probe(state)

    if profile.do_permutations:
        new_subs += pl.stage_permutation_expansion(state)

    # scope enforcement before any active tool touches a host
    for host in list(state.get_keys("live_hosts")):
        if not in_scope(host, scope):
            state.remove("live_hosts", host)

    pl.stage_port_scan(state, profile)
    new_endpoints = pl.stage_crawl(state, profile)
    new_endpoints += pl.stage_dir_fuzz(state, profile)
    pl.stage_param_discovery(state)
    new_vulns = pl.stage_vuln_scan(state, profile)

    state.save()

    print(f"\nTotals: {state.summary()}")
    print(f"Found: {len(new_subs)} subdomains, {len(new_endpoints)} endpoints, {len(new_vulns)} findings")

    summarize_run(state)

    print(f"\n=== Done. State saved to {out_dir / 'state.json'} ===")


if __name__ == "__main__":
    main()
