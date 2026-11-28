# Architecture Decision Record

This file records important decisions and unresolved questions.

## ADR-001 — Local-first architecture

### Decision

Notification contents travel directly between the Android phone and Windows PC over the local network.

### Reason

The application is personal-use and notification contents are sensitive. A cloud intermediary adds infrastructure, latency, cost, and privacy exposure without solving the core problem.

### Consequence

Phone and PC must be able to communicate locally.

---

## ADR-002 — Android notification listener

### Decision

Use Android's `NotificationListenerService` as the notification acquisition mechanism.

### Reason

It is the platform API intended to receive notification events.

### Reference

https://developer.android.com/reference/kotlin/android/service/notification/NotificationListenerService

---

## ADR-003 — App-agnostic notification model

### Decision

Do not implement per-app integrations for the MVP.

### Reason

The desired behavior is "show whatever Android reports as a notification."

### Consequence

The extractor must handle multiple Android notification styles generically.

---

## ADR-004 — Windows desktop overlay

### Decision

Render notifications as a dedicated desktop overlay rather than using Windows' native notification system as the primary UI.

### Reason

The user needs:

- exact monitor selection
- exact placement
- custom bubble layout
- custom lifetime
- custom stacking
- notification content presentation

---

## ADR-005 — No notification database in MVP

### Decision

Do not persist notification bodies.

### Reason

The product is an ephemeral notification bridge. Persistence increases privacy risk and complexity without being necessary for the core workflow.

---

## ADR-006 — Windows UI framework: WPF (.NET)

### Decision

Build the Windows receiver/overlay with WPF (.NET).

### Reason

Mature, well-documented, and the most direct path to a transparent, click-through, always-on-top
overlay window plus a system tray icon. Ships as a plain executable with no MSIX packaging step,
which keeps the system easy to understand and debug per ARCHITECTURE.md's stated goal.

### Alternatives considered

- WinUI 3 / Windows App SDK — more modern, but MSIX packaging and undecorated transparent overlay
  windows are notably more involved to get working correctly.
- Avalonia — solid overlay support, but its cross-platform ability is unneeded on a Windows-only
  tool.

---

## ADR-007 — Transport: WebSocket over local network

### Decision

Use WebSocket over the local network as the protocol transport, per PROTOCOL.md's stated
candidate.

### Reason

Persistent bidirectional connection, simple message framing, natural fit for heartbeat/reconnect
logic, no polling.

---

## ADR-008 — Per-message bubbles instead of per-conversation update-in-place

### Decision

Every incoming NOTIFICATION message renders as its own independent bubble, keyed by the wire
envelope's messageId. NOTIFICATION_REMOVED is ignored for display purposes; a bubble only ever
disappears via its own expiry timer.

### Reason

Android reuses the same notificationId for every new message within one conversation, so
ARCHITECTURE.md 4.3's original "update to currently visible notification -> update bubble in
place" default would collapse a fast-moving conversation down to "latest message only" and hide
everything said in between. The user explicitly wants a running message log instead: each message
gets its own bubble, stacking newest-on-top, each expiring independently. Ignoring
NOTIFICATION_REMOVED avoids bubbles vanishing abruptly mid-read just because the phone-side
conversation was opened/cleared.

### Consequence

This intentionally diverges from ARCHITECTURE.md 4.3's dedup/update model as originally written.

---

## ADR-009 — Pairing and transport encryption: TLS with trust-on-first-use pinning

### Decision

The Windows receiver upgrades from `ws://` to `wss://` using a self-signed certificate it
generates and persists on first run. Pairing is a short-lived (2 minute) 6-digit code shown on the
PC; the phone connects, HMAC-SHA256-signs the certificate's SHA-256 fingerprint with that code,
and sends it as proof in `PAIR_REQUEST`. The PC verifies the same computation against its own
fingerprint and, on match, generates a persistent per-device shared secret and returns it in
`PAIR_RESPONSE`. The phone pins that certificate fingerprint from then on (trust-on-first-use,
like an SSH host key) rather than trusting a certificate authority.

### Reason

Closes the "notification interception" and "unauthorized notification injection" threats in
SECURITY.md's threat model using only established platform primitives (TLS, HMAC-SHA256, SHA-256)
per SECURITY.md #7 -- no invented cryptography. Binding the pairing proof to the specific
certificate fingerprint defeats a simple man-in-the-middle: an attacker presenting a different
certificate can't forge a matching proof without knowing the code.

### Consequence

Port/discovery is manual for MVP: the user reads the PC's port (7787, fixed) and pairing code off
the Windows app and enters them on the phone. No automatic discovery (mDNS/broadcast) exists yet;
that remains a genuinely unresolved future decision, not blocking Phase 5's security goal.

### Hardening and limits (release audit)

A 6-digit code has only 1,000,000 values, so the PC now treats it as single-use (a successful
pairing consumes it) and discards it after 5 wrong proofs, after which the user starts a new
pairing. Without this, anyone on the LAN could guess the code within its 2-minute window.

The limit that remains, accepted as a tradeoff for a personal LAN tool: the proof is
`HMAC(code, fingerprint)`, so an attacker who is *actively in the middle during the 2-minute
pairing window* can recover the code offline from the proof the phone sends them (1,000,000
candidates is trivial to brute-force), then pair with the real PC on the phone's behalf. The code
therefore stops casual and passive attackers, not a determined active man-in-the-middle at the
moment of pairing. Pair on a network you trust. A pairing that was clean is then protected by
certificate pinning against later interception; but if a pairing was intercepted, the phone pinned
the attacker's certificate, so re-pair on a trusted network if you ever doubt one. Closing this
fully would need a PAKE or a fingerprint comparison the user checks by eye; it was judged out of
scope for v0.1.0.

---

## ADR-010 — Reconnect authentication: HMAC-SHA256 challenge-response

### Decision

Every connection (not just first pairing) must complete an `AUTHENTICATE` exchange before the PC
accepts any `NOTIFICATION`/`NOTIFICATION_REMOVED` message. The phone sends its deviceId, a fresh
nonce, a timestamp, and `HMAC-SHA256(sharedSecret, deviceId|nonce|timestamp)`; the PC recomputes
using its stored copy of that device's secret and rejects if it doesn't match, the timestamp is
missing/unparseable, or is older than 5 minutes.

### Reason

Satisfies SECURITY.md #2 ("the PC must reject notification data from untrusted peers") and #6
(authentication state as part of required input validation) on every connection, not just the
initial pairing handshake. Unpairing (removing a device from the PC's trusted-device store)
immediately revokes it, since future `AUTHENTICATE` attempts will fail the secret lookup.

---

## ADR-011 — Notification icons: launcher icon as a base64 PNG in every notification

### Decision

The phone renders the posting app's **launcher icon** (via `PackageManager`, not the notification's
own monochrome small icon) as a 96x96 PNG and sends it base64-encoded in an optional `iconPng`
field of every `NOTIFICATION` payload. Icons are cached per package on the phone so each is
rendered once. The PC shows it beside the bubble text.

### Reason

The launcher icon is what the user recognises (the Messenger logo), and looking it up by package
name keeps the design app-agnostic per ADR-003. Small notification icons are usually white
silhouettes that read poorly on a dark bubble. Sending it with every notification (roughly 5-10 KB
over a LAN) avoids adding a second message type and a PC-side cache/request protocol; if bandwidth
ever matters, sending each icon once and caching it on the PC is the natural next step.

### Consequence

- The field is optional and additive, so `protocolVersion` stays 1.
- An icon must never cost the user the notification: the phone drops an icon over 64 KB, and the
  PC ignores an icon that is not a PNG, is over 64 KB of base64, or declares dimensions above
  256x256 (a guard against decompression bombs reaching the image decoder). This is deliberately
  more lenient than over-limit text, which the PC rejects.
- Only an authenticated phone can send an icon (unauthenticated connections never reach the
  notification path), and the PC decodes only PNG data.
- Android 11+ hides other installed apps from an app by default, and holding notification-listener
  access does not change that. Without a declaration, both the icon lookup and the existing app-name
  lookup fail for every non-system app (found on real hardware: a Messenger bubble showed
  `com.facebook.orca` and no icon, while a system-package test notification worked). The manifest
  therefore declares a `<queries>` entry for launcher apps (`MAIN`/`LAUNCHER`), which makes exactly
  the apps a user sees on their home screen visible. This is deliberately narrower than
  `QUERY_ALL_PACKAGES`, which Google Play restricts. It lets the app know which launcher apps are
  installed, on top of the notification content it already reads.

---

## ADR-012 — Protocol v2: QR pairing and challenge-response authentication

### Decision

Replace v1 pairing (6-digit code, trust-all certificate probe) and v1 authentication (timestamped
HMAC) with protocol v2 (PROTOCOL.md section 10). The PC shows a QR code carrying its addresses, port,
certificate SHA-256 fingerprint, a 16-byte session id and a 32-byte single-use token. The phone pins
the fingerprint before connecting; the PC authenticates the phone by an HMAC proof of the token;
the PC's response carries an HMAC proof of the token over the new secret; the PC activates the
device only after the phone confirms with an HMAC under the new secret, and saves it before saying
so. Every later connection answers a fresh PC challenge. v1 credentials are kept but rejected; the
phone must pair again. Libraries: QRCoder 1.8.1 (MIT) on Windows; ZXing core 3.5.4 and CameraX 1.6.2
(Apache-2.0) on Android.

### Reason

v1 pairing let an active network attacker impersonate the PC to the phone without knowing the code
(the phone trusted any certificate and any `PAIR_RESPONSE`), relay the phone's proof to obtain its
secret, or brute-force the 6-digit code offline. Delivering the fingerprint out of band (the QR code
on the PC's own screen) removes the trust-all step entirely; a high-entropy token removes guessing;
binding every proof to labels and the fingerprint, and the pending credential to its connection,
removes reinterpretation and relaying. The server challenge removes the replay window and the clock
dependency. A PAKE was rejected as heavier (no platform implementation on either side); a typed
long code as impractical.

### Consequence

Pairing needs the phone's camera (permission requested only while scanning). The QR code is
authorization material: whoever sees it in time can pair (SECURITY.md). Phones paired with v1 must
pair again; their old PC entries stay listed, marked "old pairing", until unpaired.

---

## Network path findings (Phase 5 real-device testing)

Status legend: **Confirmed** (directly tested), **Likely** (strong evidence, not exhaustively
proven), **Not yet tested**.

- **Confirmed** -- home Wi-Fi (both devices on the same router, same subnet) **works end to end**:
  pairing, authentication, and live notification delivery all succeeded, with the Windows app
  listening on `0.0.0.0:7787` and its firewall rule allowing the Private profile that this network
  is classified as. No application or router change was needed to make this work.
- **Confirmed** -- using the Android phone's own Wi-Fi hotspot as the network (PC connects to the
  phone's hotspot, bypassing the home router entirely) also works end to end: pairing,
  authentication, and live notification delivery all succeeded.
- **Confirmed** -- Windows classifies a phone hotspot connection as network category "Public," not
  "Private." The app's firewall rule initially only allowed "Private" and had to be manually
  extended to include "Public" (`Set-NetFirewallRule -Profile Private,Public`) before the hotspot
  path worked. Home Wi-Fi is classified "Private" and worked under the original rule.
- **Revised, not AP isolation** -- earlier testing on this same home Wi-Fi failed with
  `ConnectException` on Android and `Destination Host Unreachable` on a raw ping test, which at the
  time looked like router-side AP/client isolation. Retesting later, after both devices had been
  reconnected to the network for longer, succeeded with no configuration changes on either device
  or the router. The most likely explanation is transient network state right after switching
  Wi-Fi networks (ARP cache / DHCP lease / Windows network-location detection not yet settled),
  not a persistent router restriction. AP isolation was never actually confirmed by inspecting the
  router itself, so this project does not conclude the router isolates clients -- if a similar
  failure recurs, retry after both devices have been connected for at least 30-60 seconds before
  concluding it's a router limitation.
- **Not yet tested** -- USB tethering as a network path (only `adb reverse`-tunneled loopback, home
  Wi-Fi, and phone Wi-Fi hotspot have been tested).
- Both home Wi-Fi and the phone hotspot are supported, working network paths. The phone hotspot
  remains useful as a fallback if home Wi-Fi is ever unreachable, but is not required.

---

## Decisions settled during implementation

Items that were open at the start of the project and are now decided by what was built:

- **Android minimum SDK:** 29 (Android 10), set in `android/app/build.gradle.kts`.
- **Windows minimum version:** 64-bit Windows 10 (1607 or later) or Windows 11, the floor set by the
  .NET 9 runtime that the installer bundles. Only Windows 11 has been tested.
- **Notification update/removal semantics:** every notification message is its own bubble and
  `NOTIFICATION_REMOVED` is ignored for display (ADR-008).
- **Ongoing notifications:** not forwarded. The listener skips `FLAG_ONGOING_EVENT` (music players,
  downloads), along with group summaries and `CATEGORY_SERVICE` notifications.
- **Silent notifications:** mirrored like any other. The bridge does not look at alert sound or
  importance.
- **Maximum bubble count:** a user setting (slider), default 5; the oldest bubble is evicted when
  the cap is exceeded.
- **Click behavior:** none. The overlay is click-through and bubbles do nothing when clicked;
  click actions are a Phase 9 idea that needs its own security review.
- **Hover-to-pause:** built (Phase 8). The dismissal timer stops while the cursor is over a bubble
  and restarts with the full duration on leave.
- **Automatic endpoint discovery:** deliberately not built. Manual host:port entry is the accepted
  behavior per ADR-009, and the phone stores the address at pairing time. Worth revisiting (mDNS)
  only if changing networks becomes a real annoyance.

## Unresolved decisions

None that block v0.1.0. Future features (per-app filters, history, click/reply actions, grouping,
sounds, themes, automatic discovery) are optional Phase 9 work and each needs its own
privacy/security review.
