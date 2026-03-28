# Mini-IDS

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Scapy](https://img.shields.io/badge/Scapy-2.5%2B-orange)
![scikit--learn](https://img.shields.io/badge/scikit--learn-1.3%2B-yellow)

A lightweight **Network Intrusion Detection System** that combines **signature-based rules** and **machine learning anomaly detection** to identify malicious network traffic in real-time.

## Features

- **Dual detection engine**: Signature rules + Isolation Forest ML
- **9 attack types detected**:
  - Port Scan
  - SYN Flood
  - DoS (traffic volume)
  - Brute Force (SSH, RDP, MySQL, FTP, POP3, IMAP, Telnet, PostgreSQL, MSSQL)
  - DNS Tunneling
  - XMAS Scan
  - NULL Scan
  - ARP Spoofing
  - Ping Sweep
- **18 features** extracted from each packet for ML analysis
- **Real-time dashboard** with Rich terminal UI
- **PCAP analysis** mode for offline forensics
- **Alert deduplication** to reduce noise
- **CSV/JSON export** for alert data
- **Auto-training ML** with periodic retraining
- **19 unit tests** with pytest

## Project Structure

```
mini-ids/
├── main.py              # CLI entry point (live capture + PCAP analysis)
├── config.yaml          # Detection thresholds & configuration
├── requirements.txt     # Python dependencies
├── LICENSE              # MIT License
├── README.md
├── .gitignore
├── src/
│   ├── __init__.py
│   ├── capture.py       # Scapy packet sniffer with buffer & callbacks
│   ├── analyzer.py      # Feature extraction (18 features per packet)
│   ├── rules.py         # 9 signature/threshold detection rules
│   ├── ml_engine.py     # Isolation Forest anomaly detection
│   ├── alerts.py        # Alert management, dedup, CSV/JSON export
│   └── dashboard.py     # Real-time Rich terminal dashboard
├── tests/
│   ├── __init__.py
│   ├── test_rules.py    # 11 tests for all detection rules
│   └── test_analyzer.py # 8 tests for feature extraction
├── models/.gitkeep      # Saved ML models
├── logs/.gitkeep        # Alert exports
└── data/.gitkeep        # PCAP files
```

## Installation

```bash
# Clone the repository
git clone https://github.com/Hocine-Bourouih/mini-ids.git
cd mini-ids

# Install dependencies
pip install -r requirements.txt
```

## Usage

### Live Capture (requires root)

```bash
# Basic live capture
sudo python main.py --interface eth0

# With real-time dashboard
sudo python main.py --interface eth0 --dashboard

# Custom config + verbose
sudo python main.py -i eth0 -d -c config.yaml -v
```

### PCAP File Analysis

```bash
# Analyze a capture file
python main.py --pcap data/capture.pcap

# With JSON export
python main.py --pcap data/capture.pcap --export json

# Without ML (rules only)
python main.py --pcap data/capture.pcap --no-ml
```

### Options

| Flag | Description |
|------|-------------|
| `-i, --interface` | Network interface for live capture |
| `-p, --pcap` | PCAP file for offline analysis |
| `-c, --config` | Path to config file (default: config.yaml) |
| `-d, --dashboard` | Enable Rich terminal dashboard |
| `-v, --verbose` | Debug output |
| `--no-ml` | Disable ML anomaly detection |
| `--export` | Export format: csv, json, both |

## Configuration

Edit `config.yaml` to tune detection thresholds:

```yaml
detection:
  port_scan:
    threshold: 15        # Ports scanned to trigger alert
    window_seconds: 60

  syn_flood:
    threshold: 100       # SYN packets per window
    window_seconds: 10

  brute_force:
    threshold: 10        # Auth attempts per window
    ports: [22, 23, 3389, 3306, 5432, 1433, 21, 110, 143]

ml_engine:
  enabled: true
  contamination: 0.05    # Expected anomaly ratio
  training_threshold: 500 # Packets before first training
```

## Running Tests

```bash
pytest tests/ -v
```

## Architecture

```
Packet → Capture → Analyzer → ┬→ Rule Engine → Alert Manager → Dashboard
                               └→ ML Engine  ↗                → CSV/JSON
```

1. **Capture**: Scapy sniffs packets (live or PCAP)
2. **Analyzer**: Extracts 18 numeric features per packet
3. **Rule Engine**: Checks signatures and thresholds for 9 attack types
4. **ML Engine**: Isolation Forest scores anomalies
5. **Alert Manager**: Deduplicates and dispatches alerts
6. **Dashboard**: Real-time Rich terminal UI
7. **Export**: CSV/JSON alert logs

## License

MIT
