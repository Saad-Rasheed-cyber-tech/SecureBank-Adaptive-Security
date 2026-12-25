# SecureBank – Adaptive Security Banking System

**An Individual Information Security Project | COMSATS University Islamabad**

SecureBank is an educational banking security prototype developed to demonstrate how multiple security mechanisms can work together to protect digital banking accounts, authentication processes, and financial transactions.

The project combines authentication security, transaction protection, fraud detection, cryptographic mechanisms, and phishing detection in a unified banking application.

## Project Objectives

- Demonstrate multi-layer banking authentication.
- Improve protection against unauthorized account access.
- Demonstrate secure transaction verification.
- Identify potentially suspicious transaction activity.
- Explore post-quantum cryptographic mechanisms.
- Demonstrate phishing URL and QR detection.

## Key Features

### 1. Authentication and Access Security
- Multi-Factor Authentication (MFA).
- One-Time Password (OTP) verification.
- WebAuthn passkey authentication.
- Trusted-device approval.
- Role-based access control.

### 2. Transaction Security
- Transaction verification.
- Double-entry ledger.
- Digital signatures.
- Risk-based transaction review.
- Transaction audit monitoring.

### 3. Fraud Detection
- AI-assisted transaction risk assessment.
- Suspicious activity monitoring.
- Unusual transaction detection.
- Security review workflows.

### 4. Cryptographic Security
- ML-KEM-768.
- ML-DSA-65.
- X25519 hybrid cryptographic mechanisms.
- AES-256-GCM.
- HKDF-SHA256.

### 5. Phishing Detection
- URL phishing classification.
- QR code URL scanning.
- Character n-gram TF-IDF.
- Logistic Regression model.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming | Python |
| Backend | Flask |
| Database | PostgreSQL, SQLite |
| ORM | SQLAlchemy |
| Cache | Redis |
| Authentication | OTP, MFA, WebAuthn |
| Cryptography | AES-256-GCM, ML-KEM, ML-DSA |
| Machine Learning | TF-IDF, Logistic Regression |
| Testing | Pytest |
| Deployment | Docker |

## Project Architecture

The application contains several major components:

- `app/` – Main application components.
- `secure_core/` – Core security implementation.
- `security/` – Security-related modules.
- `ml/` – Machine learning resources.
- `ml_engine/` – ML engine components.
- `tests/` – Automated tests.
- `docs/` – Project documentation.
- `templates/` – Frontend templates.
- `static/` – Static frontend assets.
- `tools/` – Supporting utilities.

## Installation and Setup

### Requirements

- Python
- Visual Studio Code (optional)
- PostgreSQL or SQLite, depending on configuration
- Redis, where required
- Docker (optional)

### Windows Setup

1. Clone or download the repository.
2. Open the project folder in VS Code.
3. Run the setup script:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1
```

4. Configure environment variables using `.env.example`.
5. Run the automated tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

6. Start the application:

```powershell
.\.venv\Scripts\python.exe run.py
```

7. Open the application in your browser:

`http://localhost:5000`

Follow the configuration instructions and use development-only credentials generated for your local environment.

## Machine Learning – URL Phishing Detection

The URL detection component uses a character n-gram TF-IDF representation and Logistic Regression classifier.

It supports URL classification and QR code URL extraction.

The project documentation includes information about dataset preparation and model training.

The classifier is experimental and may produce incorrect predictions. It should not be considered a guarantee that a website is safe.

## Security and Development Limitations

SecureBank is an academic banking security prototype, not a production banking service.

- It does not process real financial transactions.
- Development authentication settings must not be used in production.
- Cryptographic implementations require independent review.
- Fraud detection models require further evaluation.
- Production deployment would require additional security controls and operational safeguards.

## Developer Contribution

**Developer:** Saad Rasheed

**Project Type:** Individual Academic Project

**Primary Contribution:** Information Security Implementation

The project focuses on integrating authentication mechanisms, transaction protection, cryptographic security, fraud detection, and security monitoring.

## Academic Achievement

**2nd Position – University Expo**

COMSATS University Islamabad

## Project Purpose

This project was developed as an academic exploration of modern digital banking security concepts and practical information security implementation.

## License

No open-source license has been assigned. All rights remain with the project owner unless a license is added.
