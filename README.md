# Mini-IDS

A lightweight Intrusion Detection System (IDS) written in Python.

Mini-IDS monitors network traffic and log files to detect suspicious activity using signature-based and threshold-based detection rules.

## Features

- **Packet sniffing** — Monitor network interfaces for suspicious traffic (requires root)
- **Log monitoring** — Watch system log files for known attack patterns
- **Signature-based detection** — Match traffic against a configurable rule set
- **Threshold alerts** — Detect port scans, brute-force attempts, and traffic spikes
- **Alert system** — Console, file, and optional webhook notifications
- **CLI interface** — Easy-to-use command-line tool

## Project Structure

```
mini-ids/
├── mini_ids/
│   ├── __init__.py
│   ├── engine.py          # Core detection engine
│   ├── rules.py           # Rule definitions and matching
│   ├── monitor.py         # Network and log monitors
│   ├── alerts.py          # Alert dispatching
│   └── cli.py             # Command-line interface
├── rules/
│   └── default.json       # Default detection rules
├── tests/
│   ├── __init__.py
│   ├── test_rules.py
│   └── test_engine.py
├── requirements.txt
└── setup.py
```

## Installation

```bash
pip install -e .
```

## Usage

```bash
# Monitor a log file
mini-ids --mode log --target /var/log/auth.log

# Monitor a network interface (requires root)
sudo mini-ids --mode network --target eth0

# Use custom rules
mini-ids --mode log --target /var/log/syslog --rules rules/custom.json

# Set alert level
mini-ids --mode log --target /var/log/auth.log --level warning
```

## Rules Format

Rules are defined in JSON:

```json
{
  "rules": [
    {
      "id": "SSH_BRUTE_FORCE",
      "description": "Detect SSH brute-force attempts",
      "type": "signature",
      "pattern": "Failed password.*ssh",
      "severity": "high",
      "threshold": 5,
      "window": 60
    }
  ]
}
```

## Running Tests

```bash
pytest tests/ -v
```

## License

MIT
