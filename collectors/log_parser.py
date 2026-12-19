import re
import json
from collections import deque


def parse_log(line):
    pattern = (
        r"^(\S+)\s+(\S+)\s+"
        r"([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
    )

    match = re.match(pattern, line)

    if not match:
        return None

    timestamp, hostname, service, pid, message = match.groups()

    event_type = "unknown"
    username = None

    if "session opened" in message:
        event_type = "session_opened"

    elif "session closed" in message:
        event_type = "session_closed"

    elif "authentication failure" in message:
        event_type = "authentication_failure"

    elif "Failed password" in message:
        event_type = "failed_login"

    elif "Accepted password" in message:
        event_type = "successful_login"

    user_match = re.search(r"for user ([\w.-]+)", message)

    if user_match:
        username = user_match.group(1)

    return {
        "timestamp": timestamp,
        "hostname": hostname,
        "service": service,
        "process_id": int(pid) if pid else None,
        "username": username,
        "event_type": event_type,
        "message": message
    }


if __name__ == "__main__":
    with open("/var/log/auth.log", encoding="utf-8",
              errors="replace") as file:

        logs = deque(file, maxlen=10)

    for line in logs:
        event = parse_log(line.strip())

        if event:
            print(json.dumps(event, indent=4))
        else:
            print("Unrecognized log format")
