# Protocol Specification

## Status

Version 2, implemented (`protocolVersion` is `2`). Transport is WebSocket over TLS (`wss://`, port
7787) with the PC certificate pinned by the fingerprint from the pairing QR code. Section 10 defines
pairing, authentication and every message type in use; nothing else is sent (liveness is handled by
WebSocket ping/pong). Version 1 (6-digit code pairing, timestamp authentication) is no longer
accepted: phones paired with it must pair again.

---

## 1. Goals

The protocol must be:

- local-first
- versioned
- explicit
- debuggable
- authenticated
- resilient to malformed input
- independent of UI technology
- capable of future backward-compatible extension

---

## 2. Transport

Candidate:

**WebSocket over local network**

Reasons:

- persistent bidirectional connection
- natural event delivery
- simple framing
- easy heartbeat/reconnect model
- no polling

Alternative:

**TCP with application-level framing**

Use only if the implementation has a clear reason to avoid WebSocket.

Do not use periodic HTTP polling for notification delivery.

---

## 3. Envelope

Conceptual:

```json
{
  "protocolVersion": 1,
  "messageType": "notification",
  "messageId": "uuid",
  "timestamp": "ISO-8601",
  "payload": {}
}
```

### Required properties

- protocol version
- message type
- unique message ID
- timestamp
- payload appropriate to message type

---

## 4. Notification payload

Conceptual:

```json
{
  "notificationId": "android-notification-key",
  "packageName": "com.example",
  "appName": "Example",
  "title": "Sender",
  "body": "Message body",
  "expandedLines": [
    "Message 1",
    "Message 2"
  ],
  "summary": null,
  "timestamp": "2026-09-20T10:00:00Z",
  "category": "message",
  "iconPng": "<base64 PNG, optional>"
}
```

Optional fields should be omitted or explicitly null according to the final schema convention.

`iconPng` is the posting app's launcher icon, rendered by the phone as a 96x96 PNG and sent with
every notification (ADR-011). It is optional and additive, so `protocolVersion` stays 1. The PC
accepts it only if it is at most 64 KB of base64, decodes to a PNG signature, and declares
dimensions no larger than 256x256. An icon that fails any of these is ignored; the notification
itself is still shown.

---

## 5. Validation

The receiver must validate:

- protocol version
- message type
- required fields
- field lengths
- array lengths
- UTF-8 validity
- timestamp format
- authentication state

Never deserialize arbitrary input directly into a trusted UI object.

---

## 6. Size limits

Hard maximums, enforced by the PC (`ProtocolLimits`); a notification that exceeds any of them is
rejected whole:

```text
app name:       256 chars
title:          1024 chars
body:           8192 chars
expanded lines: 100 entries
line length:    4096 chars
icon:           64 KB of base64, PNG, at most 256x256 (an unusable icon is ignored, not rejected)
message:        64 KB before authentication, 2 MB after
```

The phone clips text to these limits (with a trailing "…") before sending, so long notifications
still arrive.

---

## 7. Errors

Protocol errors should be machine-readable.

Conceptual:

```json
{
  "protocolVersion": 1,
  "messageType": "error",
  "messageId": "uuid",
  "payload": {
    "code": "INVALID_MESSAGE",
    "message": "Notification payload failed validation"
  }
}
```

Do not send stack traces to the remote peer.

---

## 8. Versioning

Rules:

- never silently change the meaning of an existing field
- add optional fields for backward-compatible extensions
- increment major protocol version for breaking changes
- reject unsupported major versions cleanly
- document compatibility

---

## 9. Authentication

Notification messages must not be accepted before authentication.

Conceptual state:

```text
CONNECTED
    ↓
UNAUTHENTICATED
    ↓
AUTHENTICATING
    ↓
AUTHENTICATED
    ↓
NORMAL TRAFFIC
```

Protocol v2 (section 10) replaces the v1 pairing and authentication of ADR-009/ADR-010; the design is recorded in DECISIONS.md (ADR-012) and
SECURITY.md.

---

## 10. Protocol v2: pairing, authentication and messages

Every message uses the envelope in section 3 with `"protocolVersion": 2`. Binary values in JSON
payloads are standard base64. A PC receiving any other `protocolVersion` processes nothing: to a v1
envelope it answers with a v1-format `AUTH_RESULT {success: false}` telling the phone to update
and pair again, then closes the connection (1008 "unsupported protocol version"). There is no
mixed-version operation and no fallback to v1.

### 10.1 Pairing QR code

Shown by the PC when the user clicks "Pair new device". It is authorization material: anyone who
obtains it while it is valid (2 minutes, one successful use, 5 failed attempts) can attempt to pair.

```text
nbpair:?v=2&n=<name>&h=<ipv4>[,<ipv4>...]&p=<port>&fp=<b64url>&s=<b64url>&t=<b64url>
```

| Key | Value |
|---|---|
| `v` | protocol version, exactly `2` |
| `n` | PC display name, percent-encoded UTF-8 (RFC 3986), 1-64 characters decoded |
| `h` | 1-4 IPv4 addresses, dotted decimal, comma-separated (no host names) |
| `p` | TCP port, decimal 1-65535 |
| `fp` | SHA-256 of the PC certificate's DER encoding: 32 bytes, base64url without padding |
| `s` | pairing session id: 16 random bytes, base64url without padding |
| `t` | single-use pairing token T: 32 random bytes, base64url without padding |

Both parsers are strict: the prefix must match, each key exactly once, unknown keys rejected, any
malformed value rejected. The PC also shows `fp` as 16 groups of 4 hex digits for comparison by
eye with what the phone shows before it pairs.

### 10.2 Proof encoding

Every proof is HMAC-SHA256 (32 bytes) over an unambiguous encoding:

```text
input  = enc(label) || enc(field1) || enc(field2) || ...
enc(x) = uint32 big-endian byte length of x || x
```

The label is ASCII. Session id, fingerprint (raw 32 bytes, not hex), nonces and secret are raw
bytes; the device id is UTF-8. All comparisons are constant-time.

| Proof | Key | Label | Fields, in order |
|---|---|---|---|
| pair request | T | `NB2-PAIR-REQ` | sid, deviceId, fp |
| pair response | T | `NB2-PAIR-RESP` | sid, deviceId, fp, K |
| pair confirm | K | `NB2-PAIR-OK` | deviceId, sid |
| authentication | K | `NB2-AUTH` | deviceId, serverNonce, clientNonce, fp |

Test vectors shared by the PC and phone test suites (inputs: byte `i` of each value is
`(start + i) mod 256`; T start 1, sid 101, fp 201, K 51, serverNonce 150, clientNonce 180;
deviceId `device-1`):

```text
pair request    2ab6b4e093ecdcd92e0d5bde8d335e3d660a53131e232d57ba4e1928ceedcc52
pair response   ad36deab6e333afd0bd14e73f550ac7a88d4861acab6e31525184b533aac759f
pair confirm    1ec8e9e9007961459b8f22e876935f6606d818706fee535e5bdb650305314f12
authentication  c674d70803e27ebedc44dd30d177aaaf95cc4ca448c58afb29dcfe567907f4e6
enc("AB", [01 02], [03]) = 0000000241420000000201020000000103
```

### 10.3 Pairing sequence

The phone connects with TLS pinned to `fp` from the QR code (no trust-all mode exists; a
certificate mismatch fails the handshake before anything is sent). Every connection first
receives an `AUTH_CHALLENGE`, which a pairing phone ignores. Pairing must use a new,
unauthenticated connection: on an authenticated one, `PAIR_REQUEST`/`PAIR_CONFIRM` are refused
and the connection is left as it was.

1. Phone → `PAIR_REQUEST {sessionId, deviceId, deviceName, proof = pair request proof}`. The
   device id is the phone's stable installation id.
2. PC checks the session (exists, not expired, `sessionId` matches) and the proof against its own
   certificate's fingerprint. A failure answers `PAIR_RESPONSE {success: false, error}` and counts
   towards the 5-attempt limit; the session is consumed only by a valid request.
3. PC generates K (32 random bytes) and holds the device as PENDING in memory only (not stored,
   not persisted, cannot authenticate), bound to this connection, for 30 seconds.
4. PC → `PAIR_RESPONSE {success: true, deviceId, sharedSecret: K, pcName, proof = pair response proof}`.
5. Phone verifies the proof and `deviceId` (a success flag alone is never accepted), durably saves
   the credential as its own pending credential, then sends
   `PAIR_CONFIRM {sessionId, deviceId, proof = pair confirm proof}`.
6. PC verifies it on the same connection, revokes sessions of any previous credential for that
   device id, saves the device (protocol version 2), and only then answers
   `PAIR_COMPLETE {success: true}`. Any failure (bad proof, save failure) answers
   `PAIR_COMPLETE {success: false, error}` and leaves no credential.
7. Phone promotes its pending credential over any previous pairing.

If the connection drops or confirmation doesn't arrive in 30 seconds, the PC drops the pending
device. If the phone saved the pending credential but never received `PAIR_COMPLETE`, it keeps it
and resolves it on later connections (`CredentialRotation`):

- It tries the pending credential first. Accepted → promoted. A definitive rejection (`unknown
  device`, `invalid proof`, `re-pair required`) → discarded, and the previous pairing is used.
- Network failures and non-definitive answers (e.g. `trusted device store unavailable`, or another
  certificate at the pending PC's address) are inconclusive: nothing is discarded, and after 2
  consecutive failures the phone alternates to the other credential, under the usual capped
  backoff, so neither credential starves the other.
- If the PC definitively rejects the previous pairing while a pending one exists, the phone switches
  to the pending one instead of stopping.

### 10.4 Authentication on every connection

1. PC → `AUTH_CHALLENGE {nonce: 32 random bytes}`, fresh for each connection, right after the
   WebSocket upgrade. The connection must authenticate within 10 seconds.
2. Phone → `AUTHENTICATE {deviceId, clientNonce: 32 random bytes, proof = authentication proof}`.
   The phone answers only the first challenge of a connection.
3. PC → `AUTH_RESULT {success, error}`. The challenge is consumed by the first `AUTHENTICATE`
   whatever its outcome, so it cannot be answered twice or replayed on another connection. Errors:
   `unknown device`, `re-pair required` (a protocol v1 credential), `invalid proof`,
   `no challenge`, `trusted device store unavailable`. A failure is followed by a 1008 close. The
   phone stops retrying on `unknown device` / `re-pair required` and retries rarely otherwise.

There are no timestamps in v2, so the devices' clocks don't matter.

### 10.5 Other messages

| Type | Direction | Payload |
|---|---|---|
| `NOTIFICATION` | phone → PC | the payload in section 4; only on an authorized connection |
| `NOTIFICATION_REMOVED` | phone → PC | `notificationId` (accepted, but the PC does not act on it, see ADR-008) |
| `UNPAIR` | phone → PC | `deviceId`; accepted only on an authorized connection, for its own device |
| `UNPAIR_RESULT` | PC → phone | `success`, `error`; sent before the PC closes the connection (1008 "device revoked") |

When a device is unpaired on the PC (or the phone unpairs itself), its live connections are closed
with 1008 "device revoked" and it can no longer authenticate.
