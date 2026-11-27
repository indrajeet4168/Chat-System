# Database Schema (`SCP-1`)

```mermaid
erDiagram
    users ||--o{ conversations : participates
    users ||--o{ user_sessions : owns
    users ||--o{ password_reset_tokens : requests
    users ||--o{ security_events : triggers
    conversations ||--o{ messages : contains
    conversations ||--o{ key_exchange_records : negotiates
    conversations ||--o{ encrypted_files : stores

    users {
        int id PK
        string full_name
        string username UK
        string email UK
        string password_hash
        text public_signing_key
        string public_key_fingerprint
        int key_version
        datetime created_at
        datetime last_seen
        string account_status
        boolean is_admin
        int failed_login_count
        datetime locked_until
    }

    conversations {
        int id PK
        string conversation_uuid UK
        int participant_one_id FK
        int participant_two_id FK
        datetime created_at
        datetime updated_at
    }

    messages {
        int id PK
        string message_uuid UK
        int conversation_id FK
        int sender_id FK
        int recipient_id FK
        text ciphertext
        string nonce
        text aad_metadata
        int sequence_number
        string session_id
        string content_type
        datetime sent_at
        datetime delivered_at
        datetime read_at
        string message_status
    }

    key_exchange_records {
        int id PK
        int conversation_id FK
        int initiator_id FK
        int responder_id FK
        string session_id UK
        text initiator_ephemeral_public_key
        text responder_ephemeral_public_key
        text signature_metadata
        string algorithm
        datetime created_at
        datetime confirmed_at
        string verification_status
    }

    security_events {
        int id PK
        int user_id FK
        string event_type
        string event_description
        string severity
        datetime timestamp
        int related_conversation_id FK
        string verification_status
        boolean is_simulation
    }

    user_sessions {
        int id PK
        int user_id FK
        string session_identifier UK
        datetime created_at
        datetime expires_at
        datetime revoked_at
        string user_agent
        string ip
    }

    encrypted_files {
        int id PK
        string file_uuid UK
        int conversation_id FK
        int uploader_id FK
        string storage_path
        int ciphertext_size
        text metadata_blob
        string content_hash
        datetime created_at
        datetime deleted_at
    }

    password_reset_tokens {
        int id PK
        int user_id FK
        string token_hash UK
        datetime expires_at
        datetime used_at
    }
```
