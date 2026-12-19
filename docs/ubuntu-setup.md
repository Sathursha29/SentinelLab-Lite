# Run SentinelLab Lite on Ubuntu

[Project overview](../README.md) · [SOC walkthrough](soc-walkthrough.md)

Use a local Ubuntu lab with Python 3.12. The live monitor expects readable ISO-timestamped entries in `/var/log/auth.log` and the `ss` command from iproute2. Run the monitor and web app as the same regular user.

## 1. Prepare a fresh checkout

Skip cloning and virtual environment creation if you already have a working checkout.

```bash
git clone https://github.com/Sathursha29/SentinelLab-Lite.git
cd SentinelLab-Lite
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-api.txt -r requirements-reports.txt
python -m unittest discover -s tests -v
python -m evaluation.ssh_eval
```

If the venv module is missing, install the matching Ubuntu package for Python 3.12. The synthetic evaluation works without live logs. For live collection, check both inputs before continuing.

```bash
command -v ss
test -r /var/log/auth.log && echo "Log readable" || echo "Log missing or unreadable"
```

If either check fails, verify the VM's logging setup and authorized access. Keep log permissions restricted.

## 2. Initialize the two databases

Run once from the project root with the virtual environment active.

```bash
python monitor.py --interval 15 --cycles 1
```

Look for Auth, SSH and TCP output and zero cycles with errors. Zero established sockets is a valid snapshot. The first cycle reads up to 10,000 complete lines. Later cycles continue from the saved cursor.

## 3. Start the local web app in Terminal 1

Run setup only on first use. Enter a unique 15–128 character password at the hidden prompts. The salted scrypt verifier is stored at `~/.config/sentinellab/analyst.scrypt` outside the repository.

```bash
python -m api.secure setup
python -m uvicorn api.secure:create_app --factory --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Open [the dashboard](http://127.0.0.1:8000/) inside Ubuntu. Use this exact address. The wrapper checks the host, port and local client address. Older entry points such as `api.report_server:app` bypass login. Keep them stopped. This local HTTP setup has no TLS. Keep it on loopback and use one worker.

One session is active at a time. A new login replaces the previous session. Signing out, restarting the server or reaching one hour invalidates the session. Five login submissions within a minute can trigger a temporary limit.

## 4. Monitor in Terminal 2

```bash
cd ~/SentinelLab-Lite
source .venv/bin/activate
python monitor.py --interval 15 --cycles 0
```

Adjust the directory if you cloned elsewhere. Stop with Ctrl+C. Stopping the monitor freezes collection while leaving the dashboard available. Stopping Uvicorn disconnects the browser.

## 5. Verify access and optionally refresh intelligence

In Terminal 3, the following request omits the browser session. Expect HTTP 401 and `Sign in required`.

```bash
curl -i http://127.0.0.1:8000/api/console
```

The following optional commands may download Spamhaus DROP data for relevant IP versions. Comparisons run locally. The dashboard reads the cache in `~/.cache/sentinellab` and treats feed timestamps older than 26 hours as stale.

```bash
cd ~/SentinelLab-Lite
source .venv/bin/activate
python -m intelligence.drop_check --scan
python -m detectors.risk_score --scan
```

## Troubleshooting

| Symptom | Check |
|---|---|
| Browser cannot connect | Keep Terminal 1 running and use the exact loopback URL. |
| Sign in required after a refresh | Sign in again. Check whether another browser replaced the session. |
| No SSH alerts | Check the stored event types. Desktop login failures and SSH server startup messages do not qualify. |
| No recent TCP data | Inspect Terminal 2 for errors and verify that snapshots are advancing. |
| pip times out | Check VM connectivity and DNS before retrying with a longer timeout. |

Keep databases, local credentials, raw logs, caches and real incident exports out of version control. Review staged paths with `git diff --cached --name-only`.
