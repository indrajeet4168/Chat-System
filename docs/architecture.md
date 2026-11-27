# Architecture

SecureChat Pro enforces strict separation across three layers:

```mermaid
flowchart LR
    subgraph ClientA["Browser Client A (Alice)"]
        UI_A["React UI + Labs"]
        Crypto_A["SCP-1 Crypto Engine\n(X25519, Ed25519, HKDF, AES-GCM)"]
        IDB_A["IndexedDB\n(PBKDF2-Wrapped Keys)"]
        UI_A <--> Crypto_A <--> IDB_A
    end

    subgraph Server["Untrusted Relay Server (Flask + Socket.IO)"]
        Auth["Auth & Sessions\n(Argon2id + CSRF + Rate Limit)"]
        Relay["Ciphertext & Key-Exchange Relay"]
        Presence["In-Memory Presence Registry"]
        SecMon["Metadata Security Logger"]
    end

    subgraph DB["Database (SQLite / PostgreSQL)"]
        Tables["users, conversations, messages,\nkey_exchange_records, security_events,\nuser_sessions, encrypted_files"]
    end

    subgraph ClientB["Browser Client B (Bob)"]
        UI_B["React UI + Labs"]
        Crypto_B["SCP-1 Crypto Engine"]
        IDB_B["IndexedDB"]
        UI_B <--> Crypto_B <--> IDB_B
    end

    ClientA <-->|"HTTPS + WSS\n(Ciphertext & Public Keys Only)"| Server
    ClientB <-->|"HTTPS + WSS\n(Ciphertext & Public Keys Only)"| Server
    Server <--> DB
```
