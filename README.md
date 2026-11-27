# SecureChat Pro

End-to-End Encrypted Messaging System using Authenticated X25519 Diffie–Hellman Key Exchange, Ed25519 Digital Signatures, HKDF-SHA256, and AES-256-GCM.

> **Academic Disclaimer:** SecureChat Pro is an academic cybersecurity demonstration project. It has not undergone an independent third-party security audit and should not be deployed in production without formal review.

## Architecture Overview
- **Frontend (`frontend/`)**: React + Vite + Tailwind CSS. Performs 100% of cryptography in the browser (`@noble/curves` for X25519/Ed25519, Web Crypto API for HKDF-SHA256, AES-256-GCM, SHA-256, PBKDF2-SHA256).
- **Backend (`backend/`)**: Python 3.11+ Flask + Flask-SocketIO + SQLAlchemy. Acts strictly as an untrusted relay storing only ciphertext envelopes, public keys, and metadata.
- **Database**: SQLite (development) via SQLAlchemy ORM, portable to PostgreSQL.

## Quick Start

### 1. Environment Setup
Copy `.env.example` to `.env` and set a strong `SECRET_KEY`.

### 2. Backend Setup & Database Initialization
```powershell
cd backend
py -3 -m venv .venv
.venv\Scripts\pip.exe install -r requirements.txt
cd ..
backend\.venv\Scripts\python.exe scripts\initialize_database.py
backend\.venv\Scripts\python.exe scripts\create_demo_users.py
```

### 3. Start Backend (`http://localhost:5000`)
```powershell
cd backend
.venv\Scripts\python.exe run.py
```

### 4. Start Frontend (`http://localhost:5173`)
```powershell
cd frontend
npm install
npm run dev
```

### 5. Run Automated Tests
```powershell
# Backend (pytest)
cd backend
.venv\Scripts\python.exe -m pytest tests/test_backend.py -v

# Frontend (Vitest)
cd frontend
npm test
```

## Demonstration Flow
1. Open two isolated browser sessions (e.g., Normal + Incognito) at `http://localhost:5173`.
2. Register or log in as **Alice** in Browser A and **Bob** in Browser B.
3. Alice searches for Bob in **Contacts** and clicks **Start secure chat**.
4. SCP-1 runs automatically: Ed25519-signed X25519 key exchange + HKDF-SHA256 + HMAC key confirmation. Both browsers show **End-to-End Encrypted**.
5. Send messages and encrypted files; verify delivery/read states and history decryption after refresh.
6. Explore **Key Exchange**, **AES-256-GCM Lab**, **Attack Lab** (MITM, Replay, Tampering), and **Security Dashboard**.
