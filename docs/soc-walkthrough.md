# SOC walkthrough · From alert to decision

[Project overview](../README.md) · [Ubuntu setup](ubuntu-setup.md)

## Three-minute demo

| Time | Action | What to explain |
|---|---|---|
| 0:00–0:30 | Sign in and open Overview. | The monitor collects records separately. Dashboard refresh reads the latest saved data. |
| 0:30–1:00 | Open Events and inspect unclassified records by service. | A parser can read a line while leaving its event type unknown. Desktop authentication failures do not automatically count as SSH failures. |
| 1:00–1:45 | Open SSH alerts, start the training demo and set the first case to investigating. | The synthetic peak of 12 failures exceeds the high-severity threshold. A shared IP or a stale credential can produce a similar pattern. |
| 1:45–2:15 | Choose Review & PDF and download the training report. | Point out the synthetic label, UTC window and omitted identifiers. Training state resets when the demo closes or the page reloads. |
| 2:15–3:00 | Run the evaluation below and explain one miss and one false alert. | A detector can implement its rule exactly and still miss activity an analyst cares about. |

```bash
python -m evaluation.ssh_eval
```

## Investigate a stored case

1. Check that the source, host, timestamps and peak refer to the same episode. Keep local identifiers private.
2. Review successful logins in the available window. Ask whether an expected task or shared address explains the failures.
3. Check feed coverage before interpreting a missing match. A current match does not prove the address was listed when the event occurred.
4. Record supporting evidence and the decision in your case notes. List real cases with `python -m database.alerts list`. Only change a stored status when you intend to update the database. The command format is `python -m database.alerts status ID investigating`, replacing ID with the numeric case ID.

## How priority works

| Evidence | Points |
|---|---:|
| Active SSH case with peak 5–9 | 40 |
| Active SSH case with peak 10 or more | 60 |
| Additional points for an SSH source matching DROP | +30 |
| Distinct global TCP peer matching DROP | 70 |

Scores order the review queue. A score of 90 does not mean a 90% chance of compromise. Repeated observations of a TCP peer do not increase its score.

## What I would validate next

Collect independently labelled examples from an authorized lab. Separate development and evaluation sessions by time, keep repeated copies of an episode together, and report the number of false alerts per day alongside precision and recall. Track unparsed and unclassified records separately so gaps in collection remain visible.
