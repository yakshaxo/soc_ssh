# SSH SOC Log Analyzer & Intrusion Detection Tool

A modular Python CLI tool for parsing OpenSSH (`sshd`) syslog files, detecting brute-force, user enumeration, and post-failure compromise patterns over sliding time windows, generating analytics charts, and producing a Markdown SOC report.

## Project Structure

```text
ssh_soc_detector/
├── ssh_detector/
│   ├── __init__.py
│   ├── parser.py
│   ├── detectors.py
│   ├── analytics.py
│   ├── report.py
│   └── cli.py
├── tests/
│   ├── test_parser.py
│   └── test_detectors.py
├── outputs/
└── README.md