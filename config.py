"""
config.py — named intensity presets.

Previously this scaled up automatically across 50 rounds. Now the tool
runs once, so you just pick how hard to hit it upfront with --intensity.
"""

from dataclasses import dataclass
from typing import List


@dataclass
class IntensityProfile:
    label: str
    nmap_ports: str          # "top-100" | "top-1000" | "top-5000" | "1-65535"
    nmap_timing: str         # nmap -T flag, e.g. "T3"
    crawl_depth: int         # katana crawl depth
    nuclei_severity: List[str]
    do_permutations: bool    # run dnsgen-based subdomain permutation expansion
    do_dir_fuzz: bool        # run ffuf directory brute force
    ffuf_wordlist_size: str  # "small" | "medium" | "large"


PROFILES = {
    "light": IntensityProfile(
        label="light", nmap_ports="top-100", nmap_timing="T3",
        crawl_depth=1, nuclei_severity=["info", "low"],
        do_permutations=False, do_dir_fuzz=False, ffuf_wordlist_size="small",
    ),
    "active": IntensityProfile(
        label="active", nmap_ports="top-1000", nmap_timing="T3",
        crawl_depth=2, nuclei_severity=["info", "low", "medium"],
        do_permutations=True, do_dir_fuzz=True, ffuf_wordlist_size="small",
    ),
    "aggressive": IntensityProfile(
        label="aggressive", nmap_ports="top-5000", nmap_timing="T4",
        crawl_depth=3, nuclei_severity=["medium", "high"],
        do_permutations=True, do_dir_fuzz=True, ffuf_wordlist_size="medium",
    ),
    "max": IntensityProfile(
        label="max", nmap_ports="1-65535", nmap_timing="T4",
        crawl_depth=4, nuclei_severity=["info", "low", "medium", "high", "critical"],
        do_permutations=True, do_dir_fuzz=True, ffuf_wordlist_size="large",
    ),
}


def get_profile(name: str) -> IntensityProfile:
    try:
        return PROFILES[name.lower()]
    except KeyError:
        raise ValueError(f"Unknown intensity '{name}'. Choose from: {', '.join(PROFILES)}")
