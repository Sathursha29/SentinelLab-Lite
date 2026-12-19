"""Compare historical TCP observations locally with current Spamhaus DROP ranges."""
import argparse
import json
import sqlite3
import tempfile
import time
from contextlib import closing
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.request import urlopen

from collectors.network_snapshot import DB

CACHE = Path.home() / ".cache" / "sentinellab"
CAP = 5_000_000


def parse(data, version):
    networks = set()
    stamp = None
    for line in data.decode().splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError("Unexpected DROP format")
        if "cidr" in row:
            block = ip_network(row["cidr"])
            if block.version != version or not block.prefixlen:
                raise ValueError("Unexpected network range")
            networks.add(block)
        elif "timestamp" in row:
            stamp = int(row["timestamp"])
        else:
            raise ValueError("Unexpected DROP record")
    if not networks or stamp is None:
        raise ValueError("Empty or incomplete DROP data")
    return networks, stamp


def load(version):
    CACHE.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = CACHE / f"drop_v{version}.json"
    if path.exists() and 0 <= time.time() - path.stat().st_mtime < 3600:
        return parse(path.read_bytes(), version)
    with urlopen("https://www.spamhaus.org/drop/" + path.name, timeout=20) as response:
        if not response.geturl().startswith("https://"):
            raise ValueError("HTTPS required")
        data = response.read(CAP + 1)
    if len(data) > CAP:
        raise ValueError("Oversized response")
    result = parse(data, version)
    with tempfile.NamedTemporaryFile(dir=CACHE, delete=False) as target:
        target.write(data)
    Path(target.name).replace(path)
    return result


def observations(db):
    return {ip_address(ip): count for ip, count in db.execute(
        "SELECT peer_ip, SUM(socket_count) FROM network_events WHERE scope='global' GROUP BY peer_ip")}


def compare(peers, networks):
    hits = [ip for ip in peers if any(ip in block for block in networks)]
    return len(hits), sum(peers[ip] for ip in hits)


def scan(peers):
    print("Global peers:", len(peers), "| Socket observations:", sum(peers.values()))
    if not peers:
        print("No global peers. No comparison performed.")
        return
    blocks = set()
    for version in sorted({ip.version for ip in peers}):
        nets, stamp = load(version)
        print(f"Spamhaus DROP IPv{version}:", len(nets), "ranges | Published UTC:",
              datetime.fromtimestamp(stamp, timezone.utc).isoformat())
        if not -300 <= time.time() - stamp <= 26 * 3600:
            raise ValueError("Feed outside local freshness window. Check clock and feed date.")
        blocks.update(nets)
    print("Matched peers: %d | Matched observations: %d" % compare(peers, blocks))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo", action="store_true")
    mode.add_argument("--scan", action="store_true")
    args = parser.parse_args()
    if args.demo:
        peers = {ip_address("192.0.2.8"): 3, ip_address("198.51.100.2"): 1}
        print("Demo matched peers: %d | Matched observations: %d" %
              compare(peers, {ip_network("192.0.2.0/24")}))
        return
    try:
        with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)) as db:
            peers = observations(db)
        scan(peers)
    except (OSError, ValueError, TypeError, OverflowError, sqlite3.Error) as exc:
        parser.exit(1, f"Comparison incomplete: {exc}\n")


if __name__ == "__main__":
    main()
