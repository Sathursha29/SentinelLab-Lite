"""Offline scenario checks for SentinelLab Lite. Run python -m evaluation.ssh_eval."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from database.alerts import SCHEMA, scan
from database.import_events import ingest

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def logs(times, *, ip="192.0.2.10", host="lab", service="sshd", outcome="Failed"):
    return [f"{(START + timedelta(seconds=t)).isoformat()} {host} {service}[101]: "
            f"{outcome} password for demo from {ip} port 50000 ssh2"
            for t in times]


def scenarios():
    # Labels are fixed by the scenario author. Never infer intent from the alert.
    # Name, expected rule match, assumed malicious intent, synthetic records.
    burst = logs([0, 30, 60, 90, 120, 150])
    four = logs([0, 30, 60, 90])
    return [
        ("Repeated unauthorized attempts", True, True, burst),
        ("Inclusive five-minute boundary", True, True, logs([0, 70, 140, 210, 300])),
        ("IPv6 unauthorized attempts", True, True, logs(range(7), ip="2001:db8::1")),
        ("Reordered session records", True, True, logs([200, 100, 20, 10, 0], service="sshd-session")),
        ("Late cluster after isolated failure", True, True, logs([0, 800, 810, 820, 830, 840])),
        ("Sparse unauthorized attempts", False, True, logs([0, 180, 360, 540, 720])),
        ("Short unauthorized episode", False, True, four),
        ("Stale saved credential", True, False, burst.copy()),
        ("Authorized retry after typo", False, False, logs([0])+logs([20], outcome="Accepted")),
        ("Replayed benign log lines", False, False, four*2),
        ("Successful logins", False, False, logs(range(8), outcome="Accepted")),
        ("Two clients with typos", False, False, four+logs([100, 110], ip="192.0.2.11")),
        ("Independent machines", False, False, four+logs([100, 110], host="lab2")),
        ("Benign retries beyond boundary", False, False, logs([0, 70, 140, 210, 301])),
    ]


def predict(lines):
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/"scenario.db"
        _, unparsed, _ = ingest(lines, path)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(SCHEMA)
            created, _, skipped = scan(db)
            return created > 0, unparsed, skipped


def metrics(pairs):
    counts = dict.fromkeys(("TP","FN","FP","TN"), 0)
    for expected, predicted in pairs:
        counts[("T" if expected == predicted else "F") + ("P" if predicted else "N")] += 1
    tp, fn, fp, tn = counts.values()

    def ratio(n, d):
        return n/d if d else None

    return counts, {"Accuracy": ratio(tp+tn, tp+tn+fp+fn),
                    "Precision": ratio(tp, tp+fp), "Recall": ratio(tp, tp+fn),
                    "F1": ratio(2*tp, 2*tp+fp+fn), "False positive rate": ratio(fp, fp+tn)}


def main():
    print("Synthetic SSH evaluation | One prediction per isolated scenario")
    results = [(name, rule, intent, *predict(lines)) for name, rule, intent, lines in scenarios()]
    print(f"Scenarios: {len(results)} | Unparsed lines: {sum(r[4] for r in results)}"
          f" | Skipped rows: {sum(r[5] for r in results)}")
    for index, title in [(1, "Rule conformance"), (2, "Assumed malicious intent")]:
        print("\n"+title)
        counts, rates = metrics((r[index], r[3]) for r in results)
        print("Expected      Alert   No alert")
        print(f"Positive   {counts['TP']:8}   {counts['FN']:8}")
        print(f"Negative   {counts['FP']:8}   {counts['TN']:8}")
        for name, value in rates.items():
            print(name, "N/A" if value is None else f"{value:.2%}")
        for row in results:
            if row[index] != row[3]:
                print("FP" if row[3] else "FN", "-", row[0])
    print("\nIllustrative only. Two scenarios share identical logs but have opposite intent.")
    print("These scores cannot estimate performance on live traffic.")


if __name__ == "__main__":
    main()
