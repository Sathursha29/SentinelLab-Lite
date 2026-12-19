"""Enrich unknown desktop events without changing the original V2 parser."""
import re

RULES = [
    ("gnome-keyring-daemon", r"The Secret Service was already initialized$", "keyring_already_initialized"),
    ("gnome-keyring-daemon", r"discover_other_daemon: \d+$", "keyring_discovery"),
    ("polkitd", r"Registered Authentication Agent for unix-session:", "auth_agent_registered"),
    ("polkitd", r"Unregistered Authentication Agent for unix-session:", "auth_agent_unregistered"),
    ("systemd-logind", r"Session \S+ logged out\.", "session_logged_out"),
    ("systemd-logind", r"Removed session \S+\.", "session_removed"),
]


def enrich(event):
    if event["event_type"] != "unknown":
        return event
    service, message = event["service"], event["message"]
    for name, pattern, label in RULES:
        if service == name and re.match(pattern, message):
            return dict(event, event_type=label)
    if service == "pkexec":
        match = re.match(r"([^:\s]+): Executing command \[USER=([^\]]+)\]", message)
        if match:
            return dict(event, event_type="pkexec_command", username=match[1],
                        target_user=match[2])
    return event
