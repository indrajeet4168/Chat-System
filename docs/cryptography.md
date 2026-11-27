# Cryptography Specification — SCP-1

## 1. Primitives
| Purpose | Algorithm | Implementation |
|---|---|---|
| Identity Signing | Ed25519 | `@noble/curves/ed25519` |
| Ephemeral Key Agreement | X25519 (ECDH) | `@noble/curves/ed25519` (`x25519`) |
| Key Derivation | HKDF-SHA256 | Web Crypto `SubtleCrypto` |
| Authenticated Encryption | AES-256-GCM (96-bit CSPRNG nonce, 128-bit tag) | Web Crypto `SubtleCrypto` |
| Fingerprints | SHA-256 | Web Crypto `SubtleCrypto` |
| Local Key Wrapping | PBKDF2-SHA256 (600,000 iterations) + AES-256-GCM | Web Crypto `SubtleCrypto` |

## 2. Trust On First Use (TOFU) & Key Change Detection
When a client first fetches a contact's Ed25519 public key, it pins `(userId -> publicSigningKey, fingerprint)` in IndexedDB. If the server later returns a different key, SCP-1 **blocks** session establishment, displays an identity-change warning, records a `identity_key_changed` security event, and requires explicit user acceptance.

## 3. Authenticated Ephemeral Key Exchange
1. Alice generates a fresh ephemeral X25519 key pair and random 128-bit `session_id`.
2. Alice constructs a canonical JSON transcript and signs it with her Ed25519 identity key (`key_exchange_offer`).
3. Bob verifies Alice's signature against her pinned identity key, checks timestamp freshness, validates the ephemeral public key (32 bytes, non-zero, not low-order), generates his own ephemeral X25519 pair, and signs a transcript containing `SHA-256(offer_transcript)` (`key_exchange_answer`).
4. Both compute `shared = X25519(own_eph_priv, peer_eph_pub)`, reject all-zero shared secrets, and derive directional keys with HKDF-SHA256 (`salt = SHA-256(transcript_A || transcript_B)`):
   - `"SCP-1 message-key A->B"`
   - `"SCP-1 message-key B->A"`
   - `"SCP-1 file-wrap-key"`
   - `"SCP-1 key-confirmation"`
5. Both zeroize raw ephemeral private keys and the shared secret, then exchange `HMAC-SHA256(confirm_key, "confirm|" + role + "|" + transcript_hash)`. Only after both MACs verify does the UI show **End-to-End Encrypted**.

## 4. Message Envelope, AAD, and Replay Protection
Each message is padded to 64-byte multiples and encrypted with AES-256-GCM using a 96-bit CSPRNG nonce and canonical AAD (`v, message_id, conversation_id, session_id, sender_id, recipient_id, seq, content_type`). Receivers enforce:
1. Schema validation
2. Known confirmed session and matching participants
3. Strictly increasing per-direction `seq`
4. Unseen `message_id`
5. AES-256-GCM tag verification with canonical AAD

## 5. Limitations & Future Work
- **No Double Ratchet**: SCP-1 provides authenticated key agreement and per-session key freshness, **not** per-message forward secrecy or post-compromise security of the Signal Double Ratchet.
- **Metadata Visibility**: The server observes sender/recipient IDs, timestamps, and ciphertext sizes.
- **Local Storage Risks**: Browser IndexedDB is exposed to same-origin XSS or device malware.
- **TOFU Model**: Users must compare safety numbers out-of-band to detect a first-connection MITM.
- **No Multi-Device Sync / Formal Audit**: Keys are bound to the local browser unless exported via encrypted backup.
