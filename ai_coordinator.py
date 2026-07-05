"""
ai_coordinator.py — optional. Silently no-ops if no API key is set.

Hands the LLM what was found this run and asks it to flag what's worth a
human's attention first. Works with any OpenAI-chat-compatible endpoint —
NVIDIA NIM, OpenRouter, etc — just point RECONLOOP_LLM_URL at it.
"""

import json
import os
import urllib.request

API_URL = os.environ.get("RECONLOOP_LLM_URL", "https://integrate.api.nvidia.com/v1/chat/completions")
API_KEY = os.environ.get("RECONLOOP_LLM_KEY")
MODEL = os.environ.get("RECONLOOP_LLM_MODEL", "meta/llama-3.1-70b-instruct")


def summarize_run(state):
    if not API_KEY:
        return

    endpoints = list(state.get_keys("endpoints"))[:40]
    vulns = list(state.get_keys("vulns"))

    if not endpoints and not vulns:
        return

    prompt = (
        "A recon run just finished.\n"
        f"Endpoints found: {endpoints}\n"
        f"Nuclei findings: {vulns}\n\n"
        "In 4-5 short bullet points: flag anything worth a human looking at "
        "first, and what to dig into next. Be concise."
    )

    payload = json.dumps({
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 400,
    }).encode()

    req = urllib.request.Request(
        API_URL,
        data=payload,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {API_KEY}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read())
            text = data["choices"][0]["message"]["content"]
            print(f"\n[AI review]\n{text}\n")
    except Exception as e:
        print(f"[!] AI review skipped ({e})")
