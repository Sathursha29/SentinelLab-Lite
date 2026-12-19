# SentinelLab Lite

A single-host Ubuntu lab for investigating repeated SSH login failures. It turns authentication logs into reviewable cases, samples established TCP connections and exports redacted incident reports.

**Python 3.12 · SQLite · FastAPI · ReportLab**  
[Ubuntu setup](docs/ubuntu-setup.md) · [SOC walkthrough](docs/soc-walkthrough.md) · [Evaluation code](evaluation/ssh_eval.py)

## What earns an alert?

Five failed SSH logins from the same IP to the same host within five minutes trigger review. The boundary is inclusive. A peak of ten or more raises severity to high. A gap longer than five minutes separates episodes.

For example, six failures in 150 seconds could come from an unauthorized user or a scheduled task with an old password. Both produce the same alert. The analyst can check for successful SSH logins from the same source on the same host, from the first failure through 15 minutes after the last failure. This check depends on available records.

## Architecture

```mermaid
flowchart TD
    A["Ubuntu auth.log"] --> B["Monitor · parse and deduplicate"]
    B --> C[("sentinel.db · events and cursor")]
    C --> D["SSH sliding window"]
    D --> E[("sentinel.db · alerts")]
    F["ss · established TCP"] --> G["Monitor · snapshot"]
    G --> H[("network.db")]
    I["Manual DROP scan"] --> J["Local range cache"]
    E --> K["Review priorities"]
    H --> K
    J --> K
    C --> L["Local authenticated web app"]
    K --> L
    H --> L
    E --> L
    L --> M["Dashboard and API"]
    L --> N["Redacted PDF"]
```

The monitor writes two SQLite files. Events and alerts share one file. The dashboard reads stored data and cached intelligence. Refreshing the page does not collect logs or download feeds.

## Try the detector offline

From the repository root with Python 3.12, run the evaluation using only the standard library.

```bash
python3 -m evaluation.ssh_eval
```

Each scenario goes through log parsing, SQLite import and the same alert scan the monitor uses. The evaluator creates temporary databases and makes one yes/no prediction per scenario.

### Results at commit fa9186a

All **108 automated tests** passed in the development lab. The 14 synthetic scenarios yielded two different assessments of the same predictions.

| Assessment | True positives | False positives | False negatives | True negatives |
|---|---:|---:|---:|---:|
| Expected rule behavior | 6 | 0 | 0 | 8 |
| Assumed malicious intent | 5 | 1 | 2 | 6 |

Against the assigned intent labels, precision was **83.33%**, recall **71.43%**, F1 **76.92%**, accuracy **78.57%** and false positive rate **14.29%**. The rule missed one short episode and one sparse episode. A stale credential generated the false alert.

Two scenarios deliberately share identical logs and opposite intent labels. These hand-written cases demonstrate a detection trade-off. They cannot establish accuracy on live traffic.

## Explore the project

| Task | Implementation |
|---|---|
| Resume log ingestion and sample TCP connections | [Monitor](monitor.py) |
| Parse ISO timestamps and classify authentication events | [Log parser](collectors/log_parser.py) |
| Maintain SSH episodes and analyst status | [Alert storage](database/alerts.py) |
| Review sudo, pkexec and group changes on demand | [Privilege rules](detectors/privilege_rules.py) |
| Compare observed peers against Spamhaus DROP ranges | [Range matching](intelligence/drop_check.py) |
| Rank active alerts and matched peers | [Priority scoring](detectors/risk_score.py) |
| Restrict local access and export case summaries | [Login](api/secure.py) · [Reports](api/report_server.py) |

## Scope and limitations

- One local analyst and one server process. Use the authenticated entry point in the [setup guide](docs/ubuntu-setup.md).
- TCP snapshots can miss short connections and count a long connection more than once. Historical peers are checked against the available feed at review time.
- Unclassified events remain visible. Missing logs or feed coverage limit what an analyst can conclude from an empty dashboard.
- The lab leaves blocking and response decisions to the analyst. Training cases stay separate from stored alerts.
