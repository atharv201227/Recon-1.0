# ReconLoop

A coordinated recon pipeline: subdomain enum feeds into live-host probing,
which feeds into port scanning, crawling, fuzzing, and vuln scanning — all
tools reading from and writing to one shared state instead of working in
isolation. Runs once per invocation; you pick how hard it hits with
`--intensity`.

## How it works

```
python3 main.py target.com --scope-file scope.txt --intensity max
```

1. Subdomain enum (amass, subfinder, assetfinder — run in parallel)
2. Live host probing (httpx)
3. Permutation expansion from everything found so far (dnsgen + httpx) — skipped at `light`
4. **Scope check** — anything outside your allowlist is dropped before any active tool touches it
5. Port scan (nmap)
6. Crawl (katana, gau)
7. Directory fuzz (ffuf) — skipped at `light`
8. Param discovery (arjun)
9. Vuln scan (nuclei)
10. Save state, optional AI summary of what looks worth a look

## Intensity levels

| Level | Ports | Crawl depth | Nuclei severity | Permutations / fuzzing |
|---|---|---|---|---|
| `light` | top 100 | 1 | info, low | off |
| `active` | top 1000 | 2 | + medium | on, small wordlist |
| `aggressive` | top 5000 | 3 | + high | on, medium wordlist |
| `max` (default) | all 65535 | 4 | + critical | on, large wordlist |

## Required tools

Install whichever of these you want active (missing ones are skipped
automatically, not fatal):

```bash
# ProjectDiscovery tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Others (apt or go, depending on your Kali setup)
sudo apt install amass nmap ffuf gitleaks assetfinder gowitness seclists
pip install arjun dnsgen
go install github.com/tomnomnom/gau/v2/cmd/gau@latest
```

## Usage

```bash
# Full-power single pass
python3 main.py example.com --scope-file scope.txt

# Lighter/faster pass
python3 main.py example.com --scope-file scope.txt --intensity light

# Custom output location
python3 main.py example.com --scope-file scope.txt --out ./results
```

Copy `scope.example.txt` to `scope.txt` and fill in whatever domains are
covered by your authorization/bug bounty program scope. Anything outside
that list gets filtered before nmap/ffuf/nuclei touch it — this matters
both technically and because staying in-scope is usually a hard
requirement of the program itself.

## Optional: AI summary

Set these env vars to get a short LLM-written summary at the end flagging
what's worth a look:

```bash
export RECONLOOP_LLM_KEY="your-api-key"
export RECONLOOP_LLM_URL="https://integrate.api.nvidia.com/v1/chat/completions"  # or OpenRouter, etc
export RECONLOOP_LLM_MODEL="meta/llama-3.1-70b-instruct"
```

Leave `RECONLOOP_LLM_KEY` unset and this step is silently skipped.

## Output

Everything lands in `--out` (default `./reconloop_output/`):
- `state.json` — every subdomain, live host, open port, endpoint, param,
  and vuln finding, tagged with which tool(s) found it.

## Files

| File | Purpose |
|---|---|
| `main.py` | Entrypoint — runs the pipeline once |
| `config.py` | Named intensity presets (light/active/aggressive/max) |
| `state_store.py` | Shared state all tools read/write |
| `scope.py` | Allowlist enforcement |
| `tool_wrappers.py` | subprocess wrappers per tool |
| `pipeline.py` | Stage functions that chain tool outputs together |
| `ai_coordinator.py` | Optional LLM run-summary |
