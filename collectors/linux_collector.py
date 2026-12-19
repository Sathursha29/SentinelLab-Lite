from collections import deque
from pathlib import Path

LOG_FILE = Path("/var/log/auth.log")


def collect_logs():
    try:
        with LOG_FILE.open("r", encoding="utf-8",
                           errors="replace") as file:
            logs = deque(file, maxlen=10)

        print("\n=== SentinelLab Lite ===")
        print(f"Collected events: {len(logs)}\n")

        for log in logs:
            print(log.strip())

    except FileNotFoundError:
        print("Authentication log not found.")

    except PermissionError:
        print("Permission denied. Cannot read logs.")


if __name__ == "__main__":
    collect_logs()
