# SentinelX — SOC Monitoring & Threat Detection Platform

A Python portfolio project that demonstrates defensive log analysis, rule-based alerting,
basic IOC matching, MITRE ATT&CK mapping, SQLite persistence, and report export.

## Features
- Upload `.log` or `.txt` files through a Streamlit dashboard
- Detect repeated authentication failures (brute-force heuristic)
- Detect failures across multiple usernames (password-spraying heuristic)
- Flag successful login events following failures from the same IP
- Detect a high number of distinct destination ports (port-scan heuristic)
- Identify sudo command events and local IOC matches
- Map detections to MITRE ATT&CK technique IDs
- Store alerts in SQLite and export CSV/JSON reports
- Unit tests for core detection behavior

## Requirements
- Python 3.10+
- Windows, macOS, or Linux

## Setup (Windows PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

If PowerShell blocks activation, use Command Prompt:
```bat
py -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements.txt
streamlit run app.py
```

## Demo
Click **Analyze included demo logs** in the sidebar. The sample data uses documentation-only
IP ranges (RFC 5737); it is synthetic and does not represent real malicious infrastructure.

## Run tests
```bash
python -m unittest discover -s tests -v
```

## Detection logic
Rules and thresholds are in `sentinelx/rules.py`. Tune them to the environment and validate
against known-good and known-bad test data before operational use.

## Limitations
- This is a learning prototype, not an enterprise SIEM.
- Parsing is intentionally lightweight and supports common SSH/auth log patterns.
- IP extraction is IPv4-only; timestamps are generated at analysis time rather than parsed
  from each source log line.
- IOC matching is exact and uses placeholder documentation IPs in the demo.
- Heuristics can produce false positives and false negatives.
- Do not upload sensitive production logs to a public repository.

## Responsible use
Analyze only systems and logs you own or are explicitly authorized to inspect.
Review alerts with surrounding telemetry; an alert is not proof of compromise.

## Suggested roadmap
1. Add Windows Event Log and JSON log parsers.
2. Add configurable YAML detection rules and severity tuning.
3. Add allowlists, suppression windows, and alert deduplication.
4. Add GeoIP enrichment using a vetted offline database.
5. Add authentication/session correlation and analyst case notes.
6. Add Docker packaging and CI tests.
7. Add a sanitized sample dataset and screenshots to the GitHub repository.
