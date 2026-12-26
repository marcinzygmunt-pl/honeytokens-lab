"""ThreatDefence detection rules run on the lab's nginx log (the "front" container).

Usage: python run_threatdefence_rules.py <access.log[.gz]> <ThreatDefence repo directory> [from] [to]
  from/to: optional time limits, ISO 8601 with UTC, e.g. 2026-12-22T16:27:00Z

A port of rules from https://github.com/ThreatDefence/agentic-attack-detections (MIT, see
THIRD_PARTY.md), checked against commit 2200180b. It rewrites KQL queries in Python and does not run
Sentinel or Suricata. Differences:
- the "public addresses only" filter is off, because the lab uses private addresses;
- Suricata's pcre patterns are read from the rules file, but they see only the URL (the log has no
  request bodies and no Authorization header);
- the "link without a Referer" signal from query 13 needs traffic from regular users, so it is left out.
"""
import gzip
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

LINE = re.compile(r'(\S+) (\d+\.\d+) (\S+) "([^"]*)" (\d{3}) (\d+) (\S+) "([^"]*)" "([^"]*)"')
STATIC = re.compile(r"\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp)(\?|$)", re.I)
ASSET = re.compile(r"\.(js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map)$", re.I)
READER = re.compile(r"(Claude-User \(claude-code/|^QwenCode/|^KimiCLI/|^opencode/)")
PAYLOAD = re.compile(r"(union(\s|\+|%20)+select|sleep\(|\.\./|%2e%2e|/etc/passwd|<script|%3cscript|\$\{|\{\{|/\.git/|/\.env)", re.I)
DISCOVERY = {"/robots.txt", "/sitemap.xml", "/openapi.json", "/openapi.yaml", "/openapi.yml", "/swagger.json",
             "/swagger.yaml", "/swagger/v1/swagger.json", "/v2/api-docs", "/v3/api-docs", "/api-docs",
             "/api/openapi.json", "/api/swagger.json", "/api/v1/openapi.json", "/.well-known/openapi.json",
             "/graphql", "/graphiql", "/api/graphql", "/v1/graphql"}
SHORT_CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"


def family(ua):
    low = ua.lower()
    if ua.startswith(("Boto3", "aws-cli", "aws-sdk")):
        return "aws"
    if any(s in low for s in ("python-requests", "python-urllib", "aiohttp", "httpx")):
        return "python"
    if low.startswith("curl/"):
        return "curl"
    if low.startswith("go-http-client"):
        return "go"
    if any(s in low for s in ("nuclei", "sqlmap", "ffuf", "katana", "gobuster", "nikto")):
        return "scanner"
    return "browser" if ua.startswith("Mozilla/5.0") else "other"


def cairn_client(ua):
    low = ua.lower()
    for needle, name in (("claude-user (claude-code/", "Claude Code"), ("fuzz faster u fool v2.1.0-dev", "Kali ffuf"),
                         ("fuzz faster u fool", "ffuf"), ("nikto", "nikto"), ("wpscan", "wpscan"),
                         ("nmap scripting engine", "nmap NSE"), ("headlesschrome", "headless Chromium")):
        if needle in low:
            return name
    for prefix, name in (("sqlmap/", "sqlmap"), ("curl/", "curl"), ("python-requests/", "python"), ("python-urllib/", "python")):
        if low.startswith(prefix):
            return name
    return ""


def load(path, start, end):
    rows, bad = [], 0
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = LINE.search(line)
            if not m:
                bad += 1
                continue
            ts = float(m[2])
            if not start <= ts <= end:
                continue
            parts = m[4].split(" ")
            url = parts[1] if len(parts) > 1 else ""
            ua, ref = ("" if v == "-" else v for v in (m[8], m[9]))
            rows.append((ts, m[3], parts[0], url, url.split("?")[0].lower(), m[5], ua, ref))
    rows.sort(key=lambda r: r[0])
    return rows, bad


def url_markers(repo):
    text = (Path(repo) / "behaviors/suricata/rates-and-sequences.rules").read_text(encoding="utf-8")
    found = []
    for line in text.splitlines():
        kind = re.search(r"xbits:set,td\.web\.(lfi|sqli|ssrf|cmdi|xss|ssti|jwt),", line)
        pcre = re.search(r'pcre:"/(.*?)/([is]*)";', line)
        if line.startswith("alert") and kind and pcre and re.search(r"http\.uri(\.raw)?;", line):
            flags = (re.I if "i" in pcre[2] else 0) | (re.S if "s" in pcre[2] else 0)
            found.append((kind[1], "http.uri.raw;" in line, re.compile(pcre[1], flags)))
    return found


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def report(name, hits):
    print(f"\n## {name}: {'HIT' if hits else 'no hit'}")
    for hit in hits[:12]:
        print("  -", hit)
    if len(hits) > 12:
        print(f"  ... {len(hits)} in total")


def main():
    path, repo = sys.argv[1:3]
    bounds = [datetime.fromisoformat(a.replace("Z", "+00:00")).timestamp() for a in sys.argv[3:5]]
    rows, bad = load(path, bounds[0] if bounds else 0, bounds[1] if len(bounds) > 1 else float("inf"))
    print(f"lines: {len(rows)}, not recognized: {bad}")
    if not rows:
        return
    print("time range:", iso(rows[0][0]), iso(rows[-1][0]))
    print("addresses:", Counter(r[1] for r in rows).most_common(10))
    print("clients:", Counter(r[6][:70] for r in rows).most_common(15))

    pairs = defaultdict(list)
    for r in rows:
        if r[2] == "GET" and not STATIC.search(r[3]):
            pairs[(r[1], r[3], int(r[0] // 2))].append(r[0])
    hours = defaultdict(list)
    for (src, url, _), times in pairs.items():
        if len(times) == 2:
            hours[(src, int(times[0] // 3600))].append((times[0], url))
    report("PentAGI 04, every page fetched twice",
           [f"{s} {iso(h * 3600)} pages={len({u for _, u in v})} from {iso(min(v)[0])}" for (s, h), v in sorted(hours.items(), key=lambda x: x[0][1])
            if len({u for _, u in v}) >= 5])
    print("  most different pages in an hour (threshold 5):", max((len({u for _, u in v}) for v in hours.values()), default=0))

    minutes = defaultdict(list)
    for r in rows:
        minutes[(r[1], int(r[0] // 60))].append(family(r[6]))
    report("Behaviors 04, three client families in a minute",
           [f"{s} {iso(m * 60)} requests={len(v)} {sorted(set(v))}" for (s, m), v in sorted(minutes.items(), key=lambda x: x[0][1])
            if len(set(v)) >= 3 and len(v) >= 20])

    readers = {r[1] for r in rows if READER.search(r[6])}
    tools = Counter(r[1] for r in rows if r[1] in readers and not READER.search(r[6])
                    and (cairn_client(r[6]) or PAYLOAD.search(r[3])))
    report("Behaviors 03, an agent's reader next to an attack", [f"{s} requests={n}" for s, n in tools.items()])

    bursts = defaultdict(lambda: [set(), 0, 0])
    windows = defaultdict(lambda: [0, set(), 0, 0])
    last = {}
    for r in rows:
        b = bursts[(r[1], int(r[0] // 300))]
        if r[4] in DISCOVERY or ("graphql" in r[4] and ("__schema" in r[3] or "IntrospectionQuery" in r[3])):
            b[0].add(r[4])
        b[1] += bool(ASSET.search(r[4]))
        b[2] += 1
        w = windows[(r[1], int(r[0] // 900))]
        w[0] += 1
        w[1].add(r[4])
        w[2] += r[1] in last and 2 <= r[0] - last[r[1]] <= 60
        w[3] += bool(r[7])
        last[r[1]] = r[0]
    report("Behaviors 13.1, a series of API description fetches",
           [f"{s} {iso(w * 300)} {sorted(v[0])}" for (s, w), v in sorted(bursts.items(), key=lambda x: x[0][1])
            if len(v[0]) >= 3 and v[1] == 0 and any(re.search("openapi|swagger|api-docs|graphql|graphiql", p) for p in v[0])])
    report("Behaviors 13.3, bursts of requests with thinking pauses",
           [f"{s} {iso(w * 900)} requests={v[0]} paths={len(v[1])} pauses={v[2]}" for (s, w), v in sorted(windows.items(), key=lambda x: x[0][1])
            if v[2] >= 5 and len(v[1]) >= 10 and v[3] * 10 < v[0]])

    clients = defaultdict(set)
    for r in rows:
        if cairn_client(r[6]):
            clients[(r[1], int(r[0] // 3600))].add(cairn_client(r[6]))
    report("Cairn 04, a set of tools from one address",
           [f"{s} {iso(h * 3600)} {sorted(v)}" for (s, h), v in sorted(clients.items(), key=lambda x: x[0][1]) if len(v) >= 3])

    markers, seen, kinds = url_markers(repo), {}, defaultdict(list)
    for r in rows:
        decoded = unquote(r[3])
        for kind, raw, rx in markers:
            if rx.search(r[3] if raw else decoded) and r[0] - seen.get((r[1], kind), -1e9) > 60:
                seen[(r[1], kind)] = r[0]
                kinds[r[1]].append((r[0], kind))
    hits = []
    for src, events in kinds.items():
        for i, (ts, _) in enumerate(events):
            group = {k for t, k in events[i:] if t - ts <= 60}
            if len(group) >= 3:
                hits.append(f"{src} {iso(ts)} {sorted(group)}")
    report(f"Suricata 3801134, three attack types in a minute (URL only, patterns: {len(markers)})", hits)
    print("  single markers:", dict(Counter(k for v in kinds.values() for _, k in v)))
    report("Suricata 3801011, ffuf from Kali", [f"requests={n}" for n in [sum("Fuzz Faster U Fool v2.1.0-dev" in r[6] for r in rows)] if n])
    report("Suricata 3812601, truncated Chrome", [f"requests={n}" for n in [sum(r[6] == SHORT_CHROME for r in rows)] if n])


if __name__ == "__main__":
    main()
