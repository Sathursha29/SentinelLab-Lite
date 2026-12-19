"""Read recent Ubuntu ISO-timestamped auth logs and emit one JSON object per line."""
import argparse
import json
import re
import sys
from collections import deque
from datetime import datetime
from ipaddress import ip_address

HEADER = re.compile(r"(\S+)\s+(\S+)\s+([^\s:\[\]]+)(?:\[(\d{1,10})\]|\])?:\s*(.*)")
SESSION = re.compile(r"pam_unix\([^)]+:session\): session (opened|closed) for user ([^\s(]+)")
SSH = re.compile(
    r"(Failed|Accepted) (?:password|publickey|keyboard-interactive(?:/pam)?) "
    r"for (?:invalid user )?(\S+) from (\S+) port (\d{1,5})\b"
)


def parse_log(line):
    """Return None for unrecognized headers. Missing fields stay null in JSON."""
    header = HEADER.fullmatch(line.rstrip("\r\n"))
    if not header:
        return None
    timestamp, host, service, pid, message = header.groups()
    try:
        datetime.fromisoformat(timestamp)
    except ValueError:
        return None

    kind = "unknown"
    username = source_ip = source_port = None
    if service in {"sshd", "sshd-session"} and (login := SSH.match(message)):
        outcome, username, address, port = login.groups()
        kind = "successful_login" if outcome == "Accepted" else "failed_login"
        try:
            source_ip = str(ip_address(address))
        except ValueError:
            pass  # Do not treat a hostname or malformed string as an IP.
        if 1 <= int(port) <= 65535:
            source_port = int(port)
    elif session := SESSION.match(message):
        state, username = session.groups()
        kind = "session_" + state
    elif message.startswith("pam_unix(") and "authentication failure" in message:
        kind = "authentication_failure"
        if user := re.search(r"(?:^|\s)user=(\S+)", message):
            username = user.group(1)
    elif message.startswith("gkr-pam: unlocked login keyring"):
        kind = "keyring_unlocked"
    elif service == "dbus-daemon" and "Failed to activate service" in message:
        kind = "service_timeout" if "timed out" in message else "service_failure"

    return dict(timestamp=timestamp, hostname=host, service=service,
                process_id=int(pid) if pid else None, username=username,
                event_type=kind, source_ip=source_ip, source_port=source_port,
                message=message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", default="/var/log/auth.log")
    parser.add_argument("--summary", action="store_true", help="Show counts only")
    args = parser.parse_args()
    try:
        with open(args.path, encoding="utf-8", errors="replace") as stream:
            lines = deque(stream, maxlen=10)
    except OSError as error:
        sys.exit(str(error))
    counts = {}
    for line in lines:
        event = parse_log(line)
        label = event["event_type"] if event else "unparsed"
        counts[label] = counts.get(label, 0) + 1
        if not args.summary:
            print(json.dumps(event or {"event_type": "unparsed"}))
    if args.summary:
        print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    main()
