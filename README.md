# 🛡️ cyberveille-rss

![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)
![Platform](https://img.shields.io/badge/Platform-Raspberry%20Pi%205-green)
![Focus](https://img.shields.io/badge/Focus-Cyber%20Threat%20Intelligence-red)
![License](https://img.shields.io/badge/License-MIT-yellow.svg)

> Lightweight cybersecurity RSS monitor focused on filtering noise and surfacing high-impact information.

---

## Overview

**cyberveille-rss** is an automated monitoring tool that:

- Collects selected cybersecurity RSS feeds (FR & EN)
- Classifies content (vulnerabilities, incidents, regulation)
- Enriches CVEs with official severity data (CVSS)
- Checks active exploitation (KEV catalog)
- Scores and filters relevance
- Publishes meaningful alerts to Discord

Built to run efficiently on low-resource environments like a Raspberry Pi.



## Sources

- CERT-FR
- CNIL
- BleepingComputer
- The Hacker News
- Infosecurity Magazine

(More to come)

## Project Spirit

Cybersecurity monitoring can quickly become overwhelming.

This project does not try to collect everything.
It filters first, then notifies.

Simple, pragmatic, and designed for daily operational use.



## Flow
```

RSS → Classification → Scoring → CVE Enrichment → Summary → Discord

```



## Filtering Logic

Alerts are evaluated based on:

- CVE presence
- CVSS severity
- Known active exploitation
- Ransomware / breach indicators
- Regulatory keywords
- EU / France relevance

Only items above configurable thresholds are published.



## Installation

```bash
git clone https://github.com/madz78/cyberveille-rss.git
cd cyberveille-rss
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Create `config.py`:

```python
# Webhooks configuration
DISCORD_WEBHOOK_VULN = "..."
DISCORD_WEBHOOK_NEWS = "..."
DISCORD_WEBHOOK_REG = "..."

# Thresholds
MIN_SCORE_VULN = 6
MIN_SCORE_NEWS = 6
MIN_SCORE_REG = 8

# Paths
LOG_PATH = "/yourprojectpath/veille.log"
DB_PATH = "/yourprojectpath/database.db"
```

Run:

```bash
python veille.py
```

Cron execution (daily) recommended.



## Structure

```
cyberveille-rss/
├── veille.py
├── config.py
├── database.db
├── veille.log
└── requirements.txt
```



## Roadmap

Potential future improvements:
- Digest mode
- Local dashboard
- Historical statistics
- Sector-based filtering
- Optional LLM-powered summarization



## License

MIT
