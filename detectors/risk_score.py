"""Read-only analyst priority for stored SSH alerts and historical global TCP peers."""
import argparse
import sqlite3
import time
from collections import Counter
from contextlib import closing
from ipaddress import ip_address, ip_network

from database.alerts import DB as AUTH_DB, RULE
from intelligence.drop_check import DB as NET_DB, load, observations
from detectors.ssh_failures import LIMIT


def intelligence(ips, now):
    """Keep a feed failure distinct from a checked non-match."""
    states = {}
    for version in sorted({ip.version for ip in ips if ip.is_global}):
        try:
            blocks, stamp = load(version)
            if not blocks or not -300 <= now - stamp <= 26 * 3600:
                raise ValueError("empty or stale")
            states[version] = blocks
        except (OSError, ValueError, TypeError, OverflowError):
            states[version] = None
    return states


def listed(ip, feeds):
    if not ip.is_global:
        return "out_of_scope"
    blocks = feeds.get(ip.version)
    if not blocks:
        return "unavailable"
    return "match" if any(ip in net for net in blocks) else "no_match"


def active(db):
    return [(number, ip_address(ip), peak) for number, ip, peak in db.execute(
        """SELECT id, source_ip, peak FROM alerts WHERE alert_type=?
           AND status IN ('open','investigating') ORDER BY id""", (RULE,))]


def rank(peers, alerts, feeds):
    # One finding per active SSH episode. One finding per distinct matched peer.
    # Never combine scores across episodes or add points for repeated snapshots.
    findings = []
    coverage = Counter()
    for ip in peers:
        state = listed(ip, feeds)
        coverage[state] += 1
        if state == "match":
            findings.append((70, "TCP peer in current DROP range"))
    for number, ip, peak in alerts:
        state = listed(ip, feeds)
        base = 60 if peak >= 2 * LIMIT else 40
        bonus = 30 if state == "match" else 0
        findings.append((base + bonus, f"SSH #{number} peak={peak} DROP={state}"))
    return sorted(findings, reverse=True), coverage


def report(peers, alerts, feeds):
    findings, coverage = rank(peers, alerts, feeds)
    print("Global peers:", len(peers), "| Socket observations:", sum(peers.values()))
    print("Peer DROP checks:", dict(coverage) if peers else "no data")
    print("Active SSH alerts:", len(alerts))
    for version, blocks in feeds.items():
        if not blocks:
            print(f"IPv{version} DROP unavailable or stale. Review incomplete.")
    print("Findings:", len(findings))
    if not findings:
        print("No scored findings in available evidence.")
    for (score, reason), count in Counter(findings).items():
        print(f"{score} points | {reason} | count={count}")


def demo():
    # Invented list for offline testing only. No connection to the example addresses.
    a, b = ip_address("1.1.1.1"), ip_address("8.8.8.8")
    print("Synthetic demo only")
    report({a: 10, b: 1}, [(1, a, 10), (2, b, 5)], {4: {ip_network("1.1.1.1/32")}})


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_mutually_exclusive_group(required=True)
    modes.add_argument("--demo", action="store_true")
    modes.add_argument("--scan", action="store_true")
    if cli.parse_args().demo:
        return demo()
    try:
        with closing(sqlite3.connect(NET_DB.as_uri() + "?mode=ro", uri=True)) as db:
            peers = observations(db)
        with closing(sqlite3.connect(AUTH_DB.as_uri() + "?mode=ro", uri=True)) as db:
            alerts = active(db)
        pool = set(peers) | {ip for _, ip, _ in alerts}
        report(peers, alerts, intelligence(pool, time.time()))
    except (sqlite3.Error, ValueError, TypeError) as exc:
        cli.exit(1, f"Cannot score stored data: {exc}\n")


if __name__ == "__main__":
    main()
