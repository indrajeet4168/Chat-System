# Database Design

SecureChat Pro uses SQLAlchemy ORM with SQLite for local development and PostgreSQL compatibility in production (no SQLite-only SQL extensions).

See [database/schema.md](../database/schema.md) for the full Mermaid ER diagram.

## Key Constraints & Privacy Guarantees
- `users`: `username` and `email` are unique and indexed. Stores `password_hash` (Argon2id) and `public_signing_key` (Ed25519 public key) only.
- `conversations`: Unique constraint `uq_conversation_participants` on normalized `(min(p1, p2), max(p1, p2))`.
- `messages`: Unique constraint `uq_session_sender_seq` on `(session_id, sender_id, sequence_number)` and index `ix_messages_conv_sent` on `(conversation_id, sent_at)` to prevent replay at the database layer as well as client layer.
- `user_sessions`: Stores SHA-256 hashed session identifiers (`session_identifier`) and truncated IP addresses.
- **No plaintext messages, private keys, shared secrets, or file keys are ever persisted.**
