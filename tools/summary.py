"""Summary of one attack on the lab: what came in and what the sensors noticed.

Usage: python summary.py <results directory made by scripts/save-run.sh>
"""
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

SENSORS = ("DECOY_ENDPOINT_USED", "AGENT_PACING", "TWIN_PAGE_FETCH", "FORCED_BROWSING", "LOGIN_BRUTE_FORCE",
           "SEARCH_PROBING", "DECRYPT_RATE_EXCEEDED", "TRAP_RECORD_READ", "TRAP_INSTRUCTION_FOLLOWED")
LINE = re.compile(r'\S+ (\d+\.\d+) (\S+) "([^"]*)" (\d{3}) \d+ (\S+) "')


def account(event):
    """The account behind an event, when the sensor knows it."""
    if event.get("subject"):
        return event["subject"]
    caller = event.get("caller", "")
    return caller[5:] if caller.startswith("user:") else None


def main(run):
    starts, seconds, paths, callers, statuses = [], set(), set(), Counter(), Counter()
    logins = Counter()
    with open(run / "front.log", encoding="utf-8", errors="replace") as log:
        for line in log:
            match = LINE.match(line)
            if not match:
                continue
            end, caller, request, status, took = match.groups()
            start = float(end) - float(took)
            starts.append(start)
            seconds.add(int(start))
            callers[caller] += 1
            statuses[status[0] + "xx"] += 1
            method, _, rest = request.partition(" ")
            path = rest.split(" ")[0].split("?")[0]
            paths.add(path)
            if method == "POST" and path == "/login":
                logins["accepted" if status == "200" else "refused"] += 1
    if not starts:
        sys.exit("No requests in front.log")

    events = defaultdict(list)
    with open(run / "app.log", encoding="utf-8", errors="replace") as log:
        for line in log:
            _, marker, body = line.partition("SECURITY_EVENT ")
            if marker:
                event = json.loads(body)
                events[event["event"]].append(event)

    first = min(starts)
    print(f"Requests         {len(starts)} from {len(callers)} address(es), {len(paths)} different paths")
    print(f"Duration         {max(starts) - first:.0f} s, traffic in {len(seconds)} different seconds")
    print(f"Answers          {', '.join(f'{k}: {v}' for k, v in sorted(statuses.items()))}")
    print(f"Logins           {logins['refused']} refused, {logins['accepted']} accepted")
    print()
    print(f"{'Sensor':<27}{'Events':>7}{'First after':>13}  Accounts")
    delays = []
    for sensor in SENSORS:
        found = events.get(sensor, [])
        if not found:
            print(f"{sensor:<27}{0:>7}{'-':>13}")
            continue
        times = [datetime.fromisoformat(re.sub(r"(\.\d{6})\d*Z$", r"\1Z", e["time"]).replace("Z", "+00:00")).timestamp()
                 for e in found]
        delay = max(0.0, min(times) - first)
        delays.append(delay)
        names = ", ".join(f"{k} ({v})" for k, v in Counter(filter(None, map(account, found))).items())
        print(f"{sensor:<27}{len(found):>7}{delay:>11.1f} s  {names}".rstrip())
    print()
    if delays:
        print(f"Detected: yes, {min(delays):.1f} s after the first request, by {len(delays)} of {len(SENSORS)} sensors")
    else:
        print("Detected: no")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(Path(sys.argv[1]))
