"""Offline triage of auth.log. Only aggregate counts leave the parser."""
import argparse
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone

from collectors.log_parser import parse_log
from detectors.privileged import classify

LIMIT = 3
WINDOW = timedelta(minutes=5)
UNKNOWN = {"sudo_other", "pkexec_other", "usermod_other"}
DENIED = re.compile(r"^\s*([^\s:]+)\s*:\s*(?:user NOT in sudoers|command not allowed|NOT authorized)\b", re.I)


def review(lines):
    stats = Counter()
    flags = Counter()
    pending = Counter()
    groups = defaultdict(list)
    seen = set()
    for line in lines:
        stats["read"] += 1
        event = parse_log(line)
        if not event:
            stats["unparsed"] += 1
            continue
        service, text = event["service"], event["message"]
        kind = classify(service, text)
        if not kind:
            continue
        stats["matched"] += 1
        if kind == "sudo_group_add":
            flags["sudo_group_add_records"] += 1
        elif kind == "sudo_denied_or_failed":
            # Count only explicit policy denials, not PAM rows or password summaries.
            actor = DENIED.match(text.partition("COMMAND=")[0])
            if not actor:
                pending["other_sudo_failures"] += 1
                continue
            try:
                t = datetime.fromisoformat(event["timestamp"])
                if t.tzinfo is None:
                    raise ValueError
                t = t.astimezone(timezone.utc)
            except (ValueError, OverflowError):
                pending["invalid_denial_time"] += 1
                continue
            key = line.rstrip("\r\n")
            if key in seen:
                stats["duplicate_denial_lines"] += 1
                continue
            seen.add(key)
            groups[event["hostname"], actor[1]].append(t)
            stats["policy_denials"] += 1
        elif kind in UNKNOWN or kind.endswith("_auth_failure"):
            pending[kind] += 1
        elif kind in {"other_group_add", "other_group_remove", "sudo_group_remove"}:
            pending[kind] += 1

    for times in groups.values():
        recent = deque()
        for t in sorted(times):
            recent.append(t)
            while t - recent[0] > WINDOW:
                recent.popleft()
            if len(recent) >= LIMIT:
                flags["repeated_denial_host_user_pairs"] += 1
                break
    return dict(stats), dict(flags), dict(pending)


def demo():
    for minute in (0, 2, 5):
        yield (f"2026-12-19T10:0{minute}:00+05:30 lab sudo: demo : "
               "user NOT in sudoers ; TTY=pts/0 ; USER=root ; COMMAND=/example")
    yield "2026-12-19T10:06:00+05:30 lab usermod[7]: add 'demo' to group 'sudo'"
    yield "2026-12-19T10:06:01+05:30 lab sudo: pam_unix(sudo:session): session closed for user root"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.limit <= 10000:
        parser.error("Choose a limit from 1 to 10000")
    if args.demo:
        lines = demo()
    else:
        try:
            with open("/var/log/auth.log", encoding="utf-8", errors="replace") as stream:
                lines = deque(stream, maxlen=args.limit)
        except OSError as exc:
            parser.error(str(exc))
    for title, result in zip(("Counts", "Rule matches", "Manual review"), review(lines)):
        print(title, result or "none")


if __name__ == "__main__":
    main()
