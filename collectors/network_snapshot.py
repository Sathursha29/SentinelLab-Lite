"""One local Linux TCP snapshot. Never captures payloads or infers connection direction."""
import argparse
import csv
import os
import socket
import sqlite3
import subprocess
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path

from intelligence.ip_check import load_feed, normalize

DB = Path(__file__).resolve().parents[1] / "database" / "network.db"
PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))


def scope(address):
    ip = ip_address(address)
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if any(ip in block for block in PRIVATE):
        return "private"
    if ip.is_global and not ip.is_multicast and not ip.is_reserved:
        return "global"
    return "special"


def parse(text):
    peers = Counter()
    skipped = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            fields = line.split()
            if len(fields) < 4:
                raise ValueError
            addr, port = fields[-1].rsplit(":", 1)
            if not 1 <= int(port) <= 65535:
                raise ValueError
            peer = normalize(addr.strip("[]").split("%", 1)[0])
            peers[peer, int(port)] += 1
        except ValueError:
            skipped += 1
    return peers, skipped


def capture(extra=()):
    proc = subprocess.run(["ss", "-Hnt", "state", "established", *extra],
                          capture_output=True, text=True, timeout=10, check=True)
    if proc.stderr.strip():
        print("Warning: ss reported a diagnostic. Coverage may be partial.")
        if not proc.stdout.strip():
            raise RuntimeError("No rows and an ss warning. Cannot confirm an empty snapshot.")
    peers, skipped = parse(proc.stdout)
    if skipped and not peers:
        raise RuntimeError("All returned rows were unrecognized.")
    return peers, skipped


def save(db, peers, skipped):
    db.execute("""CREATE TABLE IF NOT EXISTS snapshots(
        id INTEGER PRIMARY KEY, observed_utc TEXT NOT NULL, skipped INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS network_events(
        snapshot_id INTEGER REFERENCES snapshots(id), peer_ip TEXT, peer_port INTEGER,
        scope TEXT, socket_count INTEGER, PRIMARY KEY(snapshot_id,peer_ip,peer_port))""")
    sid = db.execute("INSERT INTO snapshots(observed_utc,skipped) VALUES(?,?)",
                     (datetime.now(timezone.utc).isoformat(), skipped)).lastrowid
    db.executemany("INSERT INTO network_events VALUES(?,?,?,?,?)",
                   [(sid, ip, port, scope(ip), n) for (ip, port), n in peers.items()])
    return sid


def match(peers, active):
    hits = {ip for ip, port in peers if ip in active}
    return len(hits), sum(n for (ip, port), n in peers.items() if ip in hits)


def summary(peers, skipped, feed=None):
    counts = Counter()
    for (ip, port), n in peers.items():
        counts[scope(ip)] += n
    print("Established sockets:", sum(counts.values()), "| Skipped:", skipped)
    print("Scopes:", dict(counts))
    if feed is None:
        print("No IOC list supplied. No comparison performed.")
    elif not peers or not feed[0]:
        print("No comparison possible.")
    else:
        print("Matched peer IPs: %d | Matching sockets: %d" % match(peers, feed[0]))


def self_test():
    # One temporary connection entirely inside the VM. No data is sent.
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        with socket.create_connection(server.getsockname(), timeout=3) as client:
            with closing(server.accept()[0]):
                key = ("127.0.0.1", client.getsockname()[1])
                rows, _ = capture(("sport", "=", str(port)))
                if key not in rows:
                    raise RuntimeError("Local test socket not visible in ss output.")
    print("Loopback check: PASS | No database writes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--snapshot", action="store_true")
    mode.add_argument("--demo", action="store_true")
    parser.add_argument("--feed", type=Path, help="Offline CSV for --snapshot")
    args = parser.parse_args()
    if args.feed and not args.snapshot:
        parser.error("--feed requires --snapshot")
    os.umask(0o077)
    try:
        if args.self_test:
            return self_test()
        if args.demo:
            peers, skipped = parse("0 0 127.0.0.1:1 127.0.0.1:2\n0 0 10.0.2.15:50000 192.0.2.10:443")
            with closing(sqlite3.connect(":memory:")) as db, db:
                save(db, peers, skipped)
            return summary(peers, skipped, ({"192.0.2.10": {"synthetic"}}, 0))
        feed = None
        if args.feed:
            with args.feed.open(encoding="utf-8-sig", newline="") as stream:
                feed = load_feed(stream, datetime.now(timezone.utc))
        peers, skipped = capture()
        with closing(sqlite3.connect(DB)) as db, db:
            sid = save(db, peers, skipped)
        print("Saved snapshot:", sid)
        summary(peers, skipped, feed)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, sqlite3.Error, csv.Error) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
