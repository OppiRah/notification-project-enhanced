# Security and Privacy Requirements

## Threat model

This is a personal utility, but the data it handles can be highly sensitive.

Threats include:

- another device on the LAN connecting to the PC
- unauthorized notification injection
- notification interception
- accidental notification logging
- stale trusted devices
- malicious/malformed protocol messages
- compromised local applications attempting to connect
- accidental cloud transmission
- exposed listening ports

---

## Requirements

### 1. No cloud dependency

Notification contents must travel:

```text
Phone → local network → user's PC
```

not:

```text
Phone → third-party server → PC
```

---

### 2. Authentication

The PC must reject notification data from untrusted peers.

Pairing should create a persistent trust relationship.

Unpairing must revoke that relationship.

---

### 3. Least exposure

Prefer binding the listener to the required local interface/address.

Do not expose the service publicly.

Document the selected port and Windows firewall behavior.

---

### 4. No notification content in normal logs

Bad:

```text
INFO Received notification:
"John: Here is the private message..."
```

Prefer:

```text
INFO Received notification from package=com.example
```

Debug logging can be explicitly enabled for development, but should make the privacy implications obvious.

---

### 5. No unnecessary persistence

Notification bodies should exist in memory only for the duration necessary to process/render them.

MVP should not maintain a notification database.

---

### 6. Input validation

All network data is untrusted.

Validate:

- message type
- protocol version
- size
- strings
- arrays
- identifiers
- timestamps
- authentication state

---

### 7. Cryptography

Do not implement cryptographic primitives manually.

Use platform/library primitives.

The final design should document:

- key generation
- key storage
- pairing
- authentication
- encryption
- key rotation/revocation

If transport encryption is provided by the selected protocol, document exactly what is protected.

---

## Implementation status (v0.1.0)

How the requirements above are met by the shipped code. Pairing and authentication are specified in
DECISIONS.md (ADR-009, ADR-010).

| Requirement | How it is met |
|---|---|
| 1. No cloud | Phone connects directly to the PC over the LAN. No server, account or analytics exist. |
| 2. Authentication | Every connection must complete `AUTHENTICATE` (HMAC-SHA256 with a per-device secret, 5-minute timestamp window) before any notification is accepted. Unpairing on the PC revokes the device immediately. |
| 3. Least exposure | The receiver listens on all interfaces on port 7787 (the phone must be able to reach it); nothing is accepted without pairing/authentication. Windows Firewall asks on first launch; allow Private networks only (Public only if you use a phone hotspot, see README). |
| 4. No content in logs | Android logs metadata only (package, category, key). The Windows Developer tab logs message type and package, never title or body. Neither logs secrets. |
| 5. No persistence | Notification text lives in memory only. Persisted: pairing data and settings. |
| 6. Input validation | Every message is validated by `ProtocolDecoder` (version, type, sizes, arrays, timestamps, auth state) and size-capped (64 KB pre-auth, 2 MB after). Icons must be a small, PNG-signed image with sane dimensions. |
| 7. Cryptography | Only platform primitives: TLS 1.2/1.3, HMAC-SHA256, SHA-256, `RandomNumberGenerator` / `SecureRandom`. Comparisons are constant-time. |

### Known limitations (accepted for a personal LAN tool)

- **The pairing QR code is authorization material (protocol v2, ADR-012).** The phone learns the
  PC's certificate fingerprint from the QR code, so a network attacker can no longer impersonate the
  PC during pairing (the earlier 6-digit-code weakness is gone). But anyone who can *see or capture
  the QR code* while it is valid (2 minutes, single use, 5 failed attempts) can pair their own
  device and send fake notifications: someone looking over your shoulder, a screen share or
  recording, or malware that can read your screen. Only show it to your own phone; a pairing you
  didn't expect appears in the PC's device list and can be unpaired there.
- **Credentials at rest (Phase 3, see "Credential storage" below)** are encrypted, but anything
  running as your Windows user (on the PC) can still use the DPAPI and CNG keys, and on a rooted
  phone the app's process can be inspected. The pre-Phase-3 plaintext originals are kept, unused,
  until you approve deleting them.
- **Replay.** Protocol v2 authenticates every connection against a fresh, single-use PC challenge,
  so a captured `AUTHENTICATE` can't be replayed; there are no timestamps and clocks don't matter.
- **Unauthenticated connections are bounded, not prevented.** At most 8 at a time, each cut off
  after 10 seconds (30 while a pairing waits for confirmation). A device on your LAN can keep those
  slots busy and delay a legitimate phone; it can never deliver a notification. The "client
  connected" indicator also counts such connections.
- **Distribution.** The Windows installer is unsigned (SmartScreen warns) and the APK is signed with
  a self-generated key, not distributed via the Play Store.

---

## Credential storage

| Credential | Where | Protection | Exportable | If the protection key is lost |
|---|---|---|---|---|
| Paired phones' shared secrets (PC) | `trusted-devices.protected` | DPAPI, **CurrentUser** scope, purpose entropy, magic header; DPAPI authenticates the data | Only by code running as the same Windows user | Store faults closed (trusts no phone); phones must pair again |
| PC TLS private key | Named CNG key in the user's Microsoft Software KSP (`server-cert.json` holds the public certificate and the key name) | Export policy None; Windows keeps the key file DPAPI-encrypted for the user | No | App refuses to start (it never silently creates a new identity, which would break every phone's pin) |
| Phone's pairing credential (active and pending slots) | `trusted_pc_v2` shared preferences | AES-256-GCM, fresh 96-bit IV per record, slot name as associated data, key in the Android Keystore | No (Keystore keys never leave it) | Credential reported unavailable; re-pair (the old record is kept, never replaced silently) |

- **Backups and transfers:** Android `allowBackup="false"`, `fullBackupContent` (API 29-30) and
  `dataExtractionRules` (API 31+, cloud backup *and* device-to-device transfer) exclude every data
  domain. Keystore keys are never backed up, so even a copied record can't be decrypted elsewhere.
  A restored or transferred phone pairs again. DPAPI data is tied to the Windows user (a restored
  profile keeps it; a different user or a reinstalled Windows doesn't).
- **Migration** from the pre-Phase-3 plaintext files runs once, is recorded in a state file
  (`storage-state.json` on the PC, `migration_state` on the phone) with the SHA-256 of the exact
  source, verifies the protected copy by decrypting it back before using it, and resumes or fails
  closed deterministically after a crash (details in `ProtectedStorage.cs` / `TrustedPcStore.kt`).
  The plaintext originals (`trusted-devices.json`, `server-cert.pfx`, the phone's `trusted_pc`
  preferences) are **kept but never used again**; deleting them requires the owner's approval.
- **No plaintext fallback:** a protected record that can't be opened is never answered from the
  plaintext original, which is stale after migration.
- **Temporary files:** writes commit by an atomic rename; an uncommitted temporary file was never
  reported as saved. The PC removes its own stale ones (encrypted or secret-free); plaintext ones
  left by older versions are kept and reported (they may contain secrets).

---

## Privacy boundary

The application may receive:

- personal messages
- email previews
- authentication/security alerts
- financial notifications
- private social-media content
- two-factor authentication notifications
- system notifications

Therefore, notification contents must be treated as sensitive data by default.
