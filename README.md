# 🛡️ Container Security Assessment Platform

**Intelligent Cloud and Container Security Assessment Platform for Automated Misconfiguration Detection and Vulnerability Analysis**

## Overview

An intelligent security assessment platform for identifying security misconfigurations and known vulnerabilities in Docker and Kubernetes environments. The system automatically collects container and configuration information, analyzes security weaknesses using predefined detection rules, correlates identified software components with known CVEs, prioritizes security risks and provides remediation recommendations.

## Features

- **Docker Environment Discovery** — Automatic container and image inventory
- **Kubernetes Security Assessment** — Pod, deployment, RBAC, and network policy analysis
- **Misconfiguration Detection** — 22 rule-based security checks (D001–D011, K001–K011)
- **Vulnerability Intelligence** — CVE correlation via NVD, CISA KEV, and OSV
- **Risk Scoring & Prioritization** — Weighted risk formula with 4 risk levels
- **Remediation Recommendations** — Actionable fixes with secure config examples
- **Security Dashboard** — Streamlit-based centralized visualization
- **ML Extension** — Optional anomaly detection and configuration classification

## Tech Stack

| Component | Technology |
|---|---|
| Language | Python 3.12+ |
| Backend | FastAPI |
| Dashboard | Streamlit + Plotly |
| Database | SQLite + SQLAlchemy |
| Container | Docker SDK for Python |
| Orchestration | Kubernetes Python Client |
| Vuln Sources | NVD, CISA KEV, OSV |
| ML (Optional) | Scikit-learn |

## Project Structure

```
container-security-platform/
├── backend/          # FastAPI backend & API routes
├── discovery/        # Docker & Kubernetes discovery modules
├── detection/        # Misconfiguration detection engine & rules
├── vulnerability/    # CVE correlation & vulnerability intelligence
├── risk_engine/      # Risk scoring & prioritization
├── remediation/      # Remediation recommendation engine
├── ml_module/        # Optional ML-based analysis
├── database/         # SQLAlchemy models & connection
├── dashboard/        # Streamlit security dashboard
├── tests/            # Pytest test suite
├── datasets/         # Test configurations (secure/insecure)
├── reports/          # Generated assessment reports
└── documentation/    # Project documentation
```

## Quick Start

```bash
# Clone the repository
git clone https://github.com/subhani-26/container-security-platform.git
cd container-security-platform

# Create virtual environment
python -m venv venv
venv\Scripts\activate  # Windows

# Install dependencies
pip install -r requirements.txt

# Start the backend
uvicorn backend.main:app --reload --port 8000

# Start the dashboard (in another terminal)
streamlit run dashboard/app.py
```

## API Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/scan/docker` | POST | Start Docker assessment |
| `/scan/kubernetes` | POST | Start Kubernetes assessment |
| `/containers` | GET | Retrieve container inventory |
| `/findings` | GET | Retrieve security findings |
| `/vulnerabilities` | GET | Retrieve vulnerability info |
| `/risk-summary` | GET | Retrieve risk analysis |
| `/reports/{scan_id}` | GET | Retrieve assessment reports |

## Security Checks

### Docker Rules (D001–D011)
Privileged containers, root user, Docker socket mounts, excessive capabilities, host network, sensitive mounts, exposed ports, missing resource limits, insecure images, Docker API exposure (A1), exposed/unauthenticated Docker Registry API (A2).

### Kubernetes Rules (K001–K011)
Privileged pods, root user, HostPath mounts, host network, excessive RBAC, anonymous access (A3), missing security context, missing network policies, insecure kubelet (A4), insecure images, etcd access controls (A5).

## Risk Scoring

```
R = 0.35×S + 0.20×E + 0.20×X + 0.15×I + 0.10×K
```

| Score | Risk Level |
|---|---|
| 80–100 | Critical |
| 60–79 | High |
| 40–59 | Medium |
| 0–39 | Low |

## License

This project is developed for academic purposes.

## Author

**subhani-26** — [GitHub](https://github.com/subhani-26)
