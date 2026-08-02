# 🛡️ Phishing Email Triage Tool

A Python command-line tool that automates the initial analysis of suspicious email (`.eml`) files by extracting Indicators of Compromise (IOCs), querying external threat intelligence services, and generating a risk-based phishing verdict.

This project was built to simulate the initial phishing investigation workflow performed by a Security Operations Center (SOC) Analyst.

---

# Features

-  Parse raw RFC822 `.eml` email files
-  Extract email headers, body, URLs, sender IPs, and attachment hashes
-  Analyze SPF, DKIM, and DMARC authentication results
-  Parse Microsoft Exchange `compauth` authentication results
-  Detect Reply-To and Return-Path anomalies
-  Extract sender IP from both `Received` and `X-Sender-IP` headers
-  Check sender IP reputation using AbuseIPDB
-  Check URL reputation using VirusTotal
-  Check attachment hash reputation using VirusTotal
-  Risk-based scoring engine (0–100)
-  Generate CLEAN / SUSPICIOUS / MALICIOUS verdicts
-  Color-coded terminal output
 Optional JSON report export

---

# Architecture

```
                    Raw Email (.eml)
                           │
                           ▼
                     Email Parser
                    (parser.py)
                           │
        ┌──────────────────┼──────────────────┐
        ▼                  ▼                  ▼
   Authentication        URLs           Attachments
 SPF / DKIM / DMARC        │                 │
     CompAuth              ▼                 ▼
                     VirusTotal        VirusTotal
                       URL API          Hash API
                           │
                           ▼
                    AbuseIPDB API
                           │
                           ▼
                   Risk Scoring Engine
                     (verdict.py)
                           │
                           ▼
                 Analyst-Friendly Report
```

---

# Project Structure

```
phishing-triage-tool/
│
├── api_checks.py          # VirusTotal & AbuseIPDB integrations
├── main.py                # CLI entry point
├── parser.py              # Email parser
├── utils.py               # Helper functions
├── verdict.py             # Risk scoring engine
├── requirements.txt
├── README.md
├── .gitignore
│
├── samples/               # Sample .eml files
│
└── output/                # JSON reports (generated)
```

---

# Installation

## Clone the repository

```bash
git clone https://github.com/nani162380/phishing-triage-tool.git

cd phishing-triage-tool
```

## Create a virtual environment

Windows

```bash
python -m venv venv

venv\Scripts\activate
```

Linux/macOS

```bash
python3 -m venv venv

source venv/bin/activate
```

## Install dependencies

```bash
pip install -r requirements.txt
```

---

# API Keys

Create a `.env` file in the project root.

```text
VT_API_KEY=your_virustotal_api_key
ABUSEIPDB_API_KEY=your_abuseipdb_api_key
```

You can obtain free API keys from:

- VirusTotal
- AbuseIPDB

---

# Usage

Analyze an email

```bash
python main.py samples/sample-1.eml
```

Skip VirusTotal URL lookups

```bash
python main.py samples/sample-1.eml --skip-urls
```

Export analysis to JSON

```bash
python main.py samples/sample-1.eml --json
```

---

# Detection Workflow

The tool combines multiple independent security signals instead of relying on a single indicator.

Some of the signals include:

- SPF authentication
- DKIM authentication
- DMARC authentication
- Microsoft Composite Authentication (`compauth`)
- Sender IP reputation
- URL reputation
- Attachment reputation
- Reply-To anomalies
- Return-Path anomalies
- Suspicious infrastructure patterns

Each indicator contributes to a cumulative risk score.

---

# Scoring

| Signal | Weight |
|---------|--------|
| SPF FAIL | +20 |
| SPF SOFTFAIL | +20 |
| SPF TEMPERROR | +10 |
| DKIM FAIL | +20 |
| DKIM NONE | +15 |
| DMARC FAIL | +20 |
| DMARC TEMPERROR | +10 |
| Microsoft COMPAUTH FAIL | +20 |
| Reply-To / Return-Path mismatch | +5 to +15 |
| High AbuseIPDB score | +30 |
| Malicious URL | +30 |
| Malicious attachment | +40 |

---

# Verdict Thresholds

| Score | Verdict |
|--------|----------|
| 0 – 30 | ✅ CLEAN |
| 31 – 60 | ⚠️ SUSPICIOUS |
| 61 – 100 | 🚨 MALICIOUS |

---

# Validation

The project was tested using:

- Custom phishing email samples
- Public phishing `.eml` datasets
- Real phishing emails from the phishing_pot repository

Testing against real-world phishing emails helped improve the parser by handling:

- Different `Received` header formats
- `X-Sender-IP` fallback extraction
- Microsoft `compauth`
- SPF / DMARC `temperror`
- Return-Path infrastructure anomalies

---

# Example Output

```
──────────────────────────────────────────────

PHISHING EMAIL TRIAGE REPORT

──────────────────────────────────────────────

Subject:
Urgent: Your PayPal account has been limited

Sender:
paypal-security@evil-phish.com

Authentication

SPF     FAIL
DKIM    FAIL
DMARC   FAIL

Sender IP

185.220.101.45

Abuse Score

96 / 100

Verdict

🚨 MALICIOUS

Risk Score

100 / 100
```


# 

#<img width="1290" height="847" alt="Screenshot 2026-08-02 154606" src="https://github.com/user-attachments/assets/76e32d2a-3dee-4c2e-9606-d246bb60670c" />


---

# Technologies Used

- Python 3
- Requests
- Colorama
- python-dotenv
- VirusTotal API v3
- AbuseIPDB API

---

# Future Improvements

Planned features for future versions:

- HTML email analysis
- QR code extraction
- WHOIS & domain age lookup
- URL redirect chain analysis
- Sandbox integration
- SIEM integration (Splunk / Microsoft Sentinel)
- YARA rule support
- Threat intelligence enrichment from additional providers

---

# Disclaimer

This project is intended for educational purposes and authorized security testing only.

Public phishing samples used during testing were obtained from:

https://github.com/rf-peixoto/phishing_pot

---

# Author

**Ambati Brahmendra Reddy**

Aspiring SOC Analyst | Cybersecurity Enthusiast

GitHub: https://github.com/nani162380
