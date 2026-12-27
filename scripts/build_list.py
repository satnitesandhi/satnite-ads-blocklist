#!/usr/bin/env python3
"""Merge, deduplicate, safely compress, and validate upstream AdGuard Home blocklists."""

from __future__ import annotations

import datetime
import os
import re
import sys
import time
import urllib.error
import urllib.request

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES_FILE = os.path.join(ROOT_DIR, "sources.txt")
EXEMPTIONS_FILE = os.path.join(ROOT_DIR, "exemptions.txt")
OUTPUT_FILE = os.path.join(ROOT_DIR, "satnite-ads-blocklist.txt")

PURE_DOM_RE = re.compile(
    r"^\|\|([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)\^$"
)
HOSTS_RE = re.compile(
    r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)$"
)
BARE_DOM_RE = re.compile(
    r"^([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)$"
)
EMITTED_PURE_RE = re.compile(
    r"^\|\|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\^$"
)

MIN_SOURCES_OK = 10
MIN_FINAL_RULES = 200_000
LOCAL_HOSTS = {"localhost", "localhost.localdomain", "broadcasthost"}


def load_list_file(path: str) -> list[str]:
    items: list[str] = []
    if not os.path.exists(path):
        return items
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            items.append(s)
    return items


def fetch_url(url: str, timeout: int = 30, retries: int = 3) -> str:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "satnite-ads-blocklist-builder/1.0"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"HTTP {resp.status}")
                return resp.read().decode("utf-8", errors="ignore")
        except (urllib.error.URLError, TimeoutError, RuntimeError, OSError) as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2 * attempt)
    raise RuntimeError(f"Failed to fetch {url}: {last_err}")


def is_exempt(domain: str, exemptions: tuple[str, ...]) -> bool:
    for root in exemptions:
        if domain == root or domain.endswith("." + root):
            return True
    return False


def main() -> int:
    sources = load_list_file(SOURCES_FILE)
    exemptions = tuple(d.lower() for d in load_list_file(EXEMPTIONS_FILE))

    if len(sources) < MIN_SOURCES_OK:
        print(f"ERROR: expected >= {MIN_SOURCES_OK} sources, got {len(sources)}", file=sys.stderr)
        return 1

    raw_rules = 0
    pure_domains: set[str] = set()
    allow_rules: set[str] = set()
    special_rules: set[str] = set()
    skipped = 0
    ok_sources = 0

    for url in sources:
        try:
            text = fetch_url(url)
        except RuntimeError as exc:
            print(f"WARN: {exc}", file=sys.stderr)
            continue
        ok_sources += 1
        src_count = 0
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith(("!", "#", "[")):
                continue
            raw_rules += 1
            src_count += 1
            low = line.lower()

            if low.startswith("@@"):
                allow_rules.add(line)
                continue

            m = PURE_DOM_RE.match(low)
            if m:
                pure_domains.add(m.group(1))
                continue

            m = HOSTS_RE.match(low)
            if m:
                dom = m.group(1)
                if dom not in LOCAL_HOSTS:
                    pure_domains.add(dom)
                continue

            m = BARE_DOM_RE.match(low)
            if m:
                pure_domains.add(m.group(1))
                continue

            if line.startswith(("||", "/", "|")) or "$" in line:
                special_rules.add(line)
            else:
                skipped += 1

        print(f"OK [{ok_sources:2d}/{len(sources)}]: {src_count:7d} rules <- {url}")

    if ok_sources < MIN_SOURCES_OK:
        print(
            f"ERROR: only {ok_sources}/{len(sources)} sources succeeded (min {MIN_SOURCES_OK})",
            file=sys.stderr,
        )
        return 1

    # Safe parent-domain collapse: only drop child if its parent is ALREADY blocked.
    collapsed = 0
    compressed: set[str] = set()
    for dom in pure_domains:
        parts = dom.split(".")
        covered = False
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in pure_domains:
                covered = True
                break
        if covered:
            collapsed += 1
        else:
            compressed.add(dom)

    # Remove exempted domains (exact, subdomain, or wildcard) from pure and special block rules.
    exempt_removed = {d for d in compressed if is_exempt(d, exemptions)}
    compressed -= exempt_removed
    special_exempt_removed = {
        r for r in special_rules
        if any(re.search(rf"(?:^|[.*|/]){re.escape(root)}(?:[\^$/]|$)", r.lower()) for root in exemptions)
    }
    special_rules -= special_exempt_removed

    # Validate every emitted pure block rule.
    sorted_pure = sorted(f"||{d}^" for d in compressed)
    for rule in sorted_pure:
        if not EMITTED_PURE_RE.match(rule):
            print(f"ERROR: invalid emitted rule: {rule}", file=sys.stderr)
            return 1

    sorted_allow = sorted(allow_rules)
    sorted_special = sorted(special_rules)
    total_final = len(sorted_pure) + len(sorted_allow) + len(sorted_special)

    if total_final < MIN_FINAL_RULES:
        print(
            f"ERROR: final rule count {total_final} below safety floor {MIN_FINAL_RULES}",
            file=sys.stderr,
        )
        return 1

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    version_tag = datetime.datetime.now(datetime.timezone.utc).strftime("%Y.%m.%d.%H%M")
    reduction_pct = (1.0 - total_final / raw_rules) * 100.0 if raw_rules else 0.0

    header = [
        "[Adblock Plus 2.0]",
        "! Title: SatNite Ads Blocklist — Compressed, Low-RAM, Auto-Updated",
        "! Description: Daily merged, deduplicated, and parent-domain-collapsed AdGuard Home blocklist from trusted upstream sources with minimal RAM footprint.",
        f"! Version: {version_tag}",
        f"! Last modified: {now_utc}",
        "! Expires: 1 day",
        "! Syntax: AdGuard Home / AdBlock",
        "! Homepage: https://github.com/satnitesandhi/satnite-ads-blocklist",
        f"! Sources OK: {ok_sources}/{len(sources)}",
        f"! Raw rules: {raw_rules} | Final rules: {total_final} (-{reduction_pct:.1f}%)",
        f"! Collapsed subdomains: {collapsed} | Exempted: {len(exempt_removed) + len(special_exempt_removed)}",
        "!",
    ]

    with open(OUTPUT_FILE, "w", encoding="utf-8", newline="\n") as out:
        out.write("\n".join(header) + "\n")
        out.write("! === Allowlist Rules (Upstream Referral / Rebind Safety) ===\n")
        for r in sorted_allow:
            out.write(r + "\n")
        out.write("\n! === Special & Regex Rules ===\n")
        for r in sorted_special:
            out.write(r + "\n")
        out.write("\n! === Compressed Domain Block Rules ===\n")
        for r in sorted_pure:
            out.write(r + "\n")

    size_mb = os.path.getsize(OUTPUT_FILE) / (1024 * 1024)
    print(
        f"BUILT_OK: {OUTPUT_FILE} | sources={ok_sources}/{len(sources)} | "
        f"raw={raw_rules:,} -> final={total_final:,} (-{reduction_pct:.1f}%) | "
        f"collapsed={collapsed:,} | exempt_removed={len(exempt_removed):,} | "
        f"allow={len(sorted_allow):,} | special={len(sorted_special):,} | "
        f"skipped={skipped:,} | size={size_mb:.2f} MB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
