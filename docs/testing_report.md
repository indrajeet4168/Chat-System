# Testing Report

## Automated Test Suites Executed

### 1. Backend (`pytest`)
Command:
```powershell
cd backend
.venv\Scripts\python.exe -m pytest tests/test_backend.py -v
```
Results: **4 passed, 0 failed**
- `test_registration_and_duplicate_and_weak_password`: PASSED
- `test_login_logout_and_session_revocation`: PASSED
- `test_conversation_authorization_and_ciphertext_only_storage`: PASSED
- `test_server_rejects_key_material_fields`: PASSED

### 2. Frontend (`Vitest`)
Command:
```powershell
cd frontend
npm test
```
Results: **8 passed, 0 failed** (`2 test files`)
- `src/crypto/crypto.test.js` (7 tests):
  - Alice & Bob SCP-1 authenticated key exchange, confirmation, and encrypted message round-trip
  - Rejection of low-order / all-zero X25519 public keys
  - Rejection of invalid Ed25519 signature (MITM substitution)
  - HKDF domain separation yielding distinct directional keys
  - AES-256-GCM rejection on wrong key, modified ciphertext byte, and modified AAD
  - Replay attack rejection (duplicate `message_id` / stale `seq`)
  - SHA-256 fingerprint grouping & Ed25519 transcript signing
- `src/components/SecurityBadge.test.jsx` (1 test):
  - Verifies `SecurityBadge` displays `"End-to-End Encrypted"` only in the verified `encrypted` state.

### 3. Production Build (`vite build`)
Command:
```powershell
cd frontend
npm run build
```
Result: **Succeeded** (clean bundle output in `frontend/dist/`).
