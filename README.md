# SecureCert Ops — PKI & Code Signing Operations Dashboard

A lightweight Python and Streamlit prototype simulating Product Security Operations workflows for certificate lifecycle management, approval checklists, expiry monitoring, and code signing verification.

## Features
- **PKI Request Queue:** Tracks simulated certificate requests (Enrollment, Renewal, Replacement, Revocation) with SLA targets and a 3-point approval checklist before completion.
- **Certificate Expiry Monitor:** Inspects local X.509 test certificates and flags `VALID`, `EXPIRING SOON` (<= 30 days), and `EXPIRED` statuses.
- **Code Signing & Verification:** Signs disposable test artifacts using RSA-2048 + SHA-256 and verifies integrity, including a tamper simulation mode.
- **Audit Trail:** Logs every approval, certificate generation, signing, and verification action with timestamps.

## Tech Stack
- **Language:** Python 3.12
- **Cryptography:** `cryptography` (X.509, RSA-PSS, SHA-256)
- **Dashboard:** Streamlit, Pandas

## Quick Start
```bash
git clone https://github.com/anwarvujji01-sketch/securecert-ops.git
cd securecert-ops
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
