"""Local, read-only privilege review. Output fixed category names and counts only."""
import argparse
import re
from collections import Counter, deque
from collectors.log_parser import parse_log

SAMPLES = (
    "sudo: demo : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id",
    "sudo: demo : user NOT in sudoers ; TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id",
    "sudo: pam_unix(sudo:auth): authentication failure; user=demo",
    "pkexec[5]: demo: Executing command [USER=root] [TTY=unknown] [COMMAND=/example]",
    "usermod[6]: add 'demo' to group 'vboxsf'",
    "usermod[7]: add 'demo' to group 'sudo'",
    "CRON[8]: pam_unix(cron:session): session opened for user root(uid=0)",
)
SERVICES = {"sudo", "pkexec", "usermod"}


def classify(service, text):
    """Return one label per log line, not one per user action."""
    if service not in SERVICES:
        return None
    if service == "usermod":
        change = re.match(r"(add|delete|remove) '([^']+)' (?:to|from) group '([^']+)'", text)
        if change:
            action, _, group = change.groups()
            name = "sudo_group" if group == "sudo" else "other_group"
            return name + ("_add" if action == "add" else "_remove")
        if "gshadow group" in text:
            return "group_shadow_record"
        return "usermod_other"
    # Avoid interpreting words inside command arguments as PAM messages or denials.
    if text.startswith("pam_unix("):
        if "authentication failure" in text:
            return service + "_auth_failure"
        if ":session): session " in text:
            return service + "_session_record"
    if service == "sudo":
        prefix, sep, _ = text.partition("COMMAND=")
        if re.search(r"user NOT in sudoers|command not allowed|NOT authorized|incorrect password attempt|a password is required", prefix, re.I):
            return "sudo_denied_or_failed"
        target = re.search(r"(?:^|;)\s*USER=([^;\s]+)", prefix)
        if sep and target:
            return "sudo_root_command_record" if target[1] in ("root", "#0") else "sudo_other_target"
        return "sudo_other"
    target = re.match(r"[^:\s]+: Executing command \[USER=([^\]]+)\]", text)
    if target:
        return "pkexec_root_command_record" if target[1] == "root" else "pkexec_other_target"
    return "pkexec_other"


def summarize(lines):
    counts = Counter()
    read = malformed = 0
    for line in lines:
        read += 1
        entry = parse_log(line)
        if entry is None:
            malformed += 1
            continue
        label = classify(entry["service"], entry["message"])
        if label:
            counts[label] += 1
    return read, malformed, counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.limit <= 10000:
        parser.error("Choose a limit from 1 to 10000.")
    if args.demo:
        lines = ["2026-12-19T10:00:00+05:30 lab " + s for s in SAMPLES]
    else:
        try:
            with open("/var/log/auth.log", encoding="utf-8", errors="replace") as stream:
                lines = deque(stream, maxlen=args.limit)
        except OSError as exc:
            parser.error(str(exc))
    read, bad, counts = summarize(lines)
    print("Read:", read, "| Matched:", sum(counts.values()), "| Unparsed:", bad)
    for label, count in sorted(counts.items()):
        print(f"{label}: {count}")


if __name__ == "__main__":
    main()
