# API & Socket.IO Documentation

## REST Endpoints
All state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) require a valid `X-CSRF-Token` header matching the `sc_csrf` cookie, and authenticated routes require an active `sc_session` HttpOnly cookie.

### Auth
- `GET /api/auth/csrf` — Issues/returns CSRF token cookie.
- `POST /api/auth/register` — Registers user with Argon2id password hash + Ed25519 public key & SHA-256 fingerprint.
- `POST /api/auth/login` — Authenticates via username/email + password (rate-limited, 5-attempt lockout).
- `POST /api/auth/logout` — Revokes current `user_sessions` record.
- `GET /api/auth/me` — Returns current authenticated user.
- `GET /api/auth/sessions` — Lists active/revoked sessions for current user.
- `POST /api/auth/sessions/<id>/revoke` — Revokes a specific session.
- `POST /api/auth/forgot-password` / `POST /api/auth/reset-password` — Single-use expiring password reset flow.

### Users & Contacts
- `GET /api/users` — Lists active users (public keys & fingerprints only).
- `GET /api/users/search?q=` — Searches users by username or full name.
- `GET /api/users/<id>` / `GET /api/users/<id>/public-key` — Returns user profile or Ed25519 public key.

### Conversations & Encrypted Messages
- `POST /api/conversations` — Creates or retrieves a 1:1 conversation (`recipient_id`).
- `GET /api/conversations` / `GET /api/conversations/<uuid>` — Lists or retrieves participant conversations.
- `GET /api/conversations/<uuid>/messages` — Paginated ciphertext envelopes.
- `POST /api/messages` — Stores and relays an encrypted SCP-1 message envelope.
- `POST /api/messages/<uuid>/delivered` / `POST /api/messages/<uuid>/read` — Updates delivery/read state.

### Key Exchange, Files & Security
- `POST /api/key-exchange/offer`, `/answer`, `/confirm`, `GET /api/key-exchange/pending/<uuid>`
- `POST /api/files/upload`, `GET /api/files/<uuid>/download`, `DELETE /api/files/<uuid>`, `GET /api/files/conversation/<uuid>`
- `GET /api/security/events`, `GET /api/security/statistics`, `POST /api/security/report`

## Socket.IO Events
Authenticated via `sc_session` cookie on `connect`:
- `user_online`, `user_offline`
- `send_encrypted_message`, `receive_encrypted_message`, `message_stored`, `message_delivered`, `message_read`
- `typing_start`, `typing_stop`
- `key_exchange_offer`, `key_exchange_answer`, `key_exchange_confirm`
- `security_alert`
