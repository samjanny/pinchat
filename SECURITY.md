# Security Documentation

This document provides a comprehensive security analysis of PinChat, including the threat model, cryptographic specifications, and security guarantees.

**Protocol version: 1** (see [PROTOCOL.md](PROTOCOL.md)). Changes in v1 relative to the implicit v0:

- All Double Ratchet DH public keys are now ECDSA-signed by the peer's identity key; a live MITM cannot swap DH keys mid-session.
- WebSocket authentication uses `Sec-WebSocket-Protocol` subprotocol negotiation; JWT never appears in URLs or logs.
- Bootstrap key is zeroed after handshake and re-extracted from the URL fragment on reconnect (was retained indefinitely in memory).
- `SIGNATURE_INVALID` is a hard session abort: WebSocket is closed with 1008 Policy Violation and auto-reconnect is suppressed.

## Table of Contents

1. [Threat Model](#threat-model)
2. [Cryptographic Primitives](#cryptographic-primitives)
3. [Security Properties](#security-properties)
4. [Attack Surface Analysis](#attack-surface-analysis)
5. [Client-Side Integrity Verification](#client-side-integrity-verification)
6. [Responsible Disclosure](#responsible-disclosure)
7. [Cryptographic Audit Status](#cryptographic-audit-status)

---

## Threat Model

### Trust Assumptions

PinChat operates under the following trust model:

| Entity | Trust Level | Rationale |
|--------|-------------|-----------|
| Client Device | Trusted | User's browser must be uncompromised |
| WebCrypto API | Trusted | Browser-native cryptographic implementation |
| Server | Untrusted | Designed to operate as blind relay |
| Network | Untrusted | All traffic assumed interceptable |
| Other Participants | Partially Trusted | Can see decrypted content within their room |

### Adversary Capabilities

We consider adversaries with the following capabilities:

#### Passive Network Adversary
- Can observe all network traffic
- Can record ciphertext for future analysis
- Cannot modify traffic in transit

**Mitigation**: TLS transport encryption + E2E encryption renders captured traffic undecryptable. A relay that terminates TLS itself accepts TLS 1.3 only (its rustls is built without TLS 1.2), with forward-secret AEAD cipher suites and two key exchange groups: the hybrid post-quantum `X25519MLKEM768` and `secp384r1`. X25519 and secp256r1 are not offered on their own (measured: a client offering only one of them gets a handshake failure). Behind a reverse proxy the proxy decides: the nginx settings in docs/reverse-proxy.md accept TLS 1.2 clients and offer the hybrid groups and P-384.

#### Active Network Adversary (MITM)
- Can intercept and modify network traffic
- Can attempt to substitute cryptographic keys

**Mitigation**:
- TLS certificate validation at transport layer
- Identity key signatures on ephemeral keys
- SAS verification for out-of-band confirmation

#### Malicious Server Operator
- Full control over server infrastructure
- Can modify server code
- Can log all incoming/outgoing data

**Mitigation**:
- All encryption occurs client-side
- Keys never transmitted to server (URL fragment)
- Server operates as blind relay by design

#### Compromised Server
- Attacker gains full server access
- Can extract all data from memory
- Can serve malicious JavaScript

**Mitigation**:
- No keys stored server-side (PFS)
- No message content accessible
- **Subresource Integrity (SRI)** enforced on all static assets
- Browser extension verifies SRI attributes match signed manifest
- CSP prevents inline script injection

### Out of Scope Threats

The following attacks are explicitly not addressed:

1. **Compromised Client Device**: Malware, keyloggers, or screen capture software on user's device
2. **Compromised Browser**: Malicious browser extensions or modified browser builds
3. **Side-Channel Attacks**: Timing attacks, power analysis on client devices
4. **Participant Misconduct**: Screenshots, recording, or deliberate disclosure
5. **Traffic Analysis**: IP addresses, connection timing, message size patterns
6. **Rubber-Hose Cryptanalysis**: Coercion of participants

---

## Cryptographic Primitives

### Bootstrap Key

The Bootstrap Key is a 256-bit AES key generated client-side when a room is created. It serves as the initial shared secret for the ECDH key exchange.

**Distribution**:
```
URL format: https://host/c/{room_id}#key={base64url_encoded_key}
```

**Security Properties**:
- Never transmitted to server (URL fragment per RFC 3986)
- Shared out-of-band (copy/paste, messaging app, QR code)
- Used only for initial handshake encryption
- Moved out of the URL bar and into tab-scoped `sessionStorage`
  immediately after the first import (see Lifecycle step 6 below), so
  the secret stops appearing in browser history, screen-shares, or any
  same-origin code reading `window.location.hash`.

**Usage**:
- Encrypts ECDH public keys during handshake (AES-GCM with AAD)
- AAD binds encrypted key to room ID, sender ID, timestamp, and nonce
- After Double Ratchet initialization, message encryption uses derived keys

**Lifecycle**:
```
1. Room creator generates Bootstrap Key (256-bit, CSPRNG)
2. Key appended to URL fragment
3. URL shared with participants (out-of-band)
4. Each participant extracts key from fragment
5. Key used to encrypt/decrypt ECDH handshake
6. After successful import, the fragment bytes are stashed in
   sessionStorage (key: `pinchat_hash:/static/chat.html?room=<room_id>`)
   and removed from window.location.hash via history.replaceState. Reload
   survives. The stash is bound to the room: a page for another room never
   reads it (audit C-F5; up to v0.9.2 the key had no room ID, so a keyless
   link to another room opened in the same tab reused this room's key and
   "Copy invite link" handed it out under the other room's ID).
7. Double Ratchet takes over for message encryption
8. cryptoManager.deleteBootstrapKey() nulls the in-memory CryptoKey
   reference after handshake completion. resetToBootstrapKey() re-reads
   the stash on reconnect / handshake retry.
```

### Identity Key Storage

ECDSA P-384 keypairs that authenticate each Double Ratchet DH header
are persisted client-side in IndexedDB under the database name
`pinchat_identity_v1` (object store `keys`). There is one keypair per
room, stored under the key `room:` followed by the hex SHA-256 of the room
ID, so the database does not list room IDs in clear. Entries carry a
`version` field and an absolute `expiresAt` timestamp (24 h from creation,
the longest room TTL). Expired entries are deleted the next time a chat
page asks for an identity, and so are entries of an older schema version:
version 1 (releases up to v0.9.4) held P-256 keypairs, which are deleted
and never loaded. Releases up to v0.9.2 kept a single entry under
the key `identity` and used it for every room; that entry is deleted on
first use and never read.

**Properties:**
- The private side is created `extractable: false` directly from
  `crypto.subtle.generateKey` - no PKCS#8 round-trip. WebCrypto §13
  applies `[[extractable]]` per side; for asymmetric ECDSA keypairs the
  *public* side is always extractable regardless of the parameter, so
  `exportKey('raw', publicKey)` for peer exchange and SAS continues to
  work. The private bytes never become reachable to JS, even
  momentarily. The pre-v0.2.5 build did this via a
  `generateKey(true)` -> `exportKey('pkcs8')` -> `importKey(..., false)`
  round-trip with a best-effort `fill(0)` on the buffer; that pattern
  briefly placed the raw private key bytes in the JS heap, and is gone
  as of v0.2.5 (finding F-02).
- IndexedDB structured-clone (W3C IndexedDB §6 + WebCrypto §13)
  preserves `[[extractable]]`, so restored CryptoKey handles remain
  non-extractable across page loads.
- The public side stays extractable so it can be serialised to raw
  bytes for transmission to the peer.
- Scope: per-origin and per room, never synced. The private key never
  leaves the browser.
- Expiry: 24 h, after which `generateIdentityKeypair()` discards the
  stale entry and mints a fresh keypair.
- Forget gesture: `IdentityKeyManager.clearStoredIdentity()` for an
  explicit "forget me on this device" reset of the current room's entry.

The reason this entry is persisted at all is identity continuity inside a
room: pre-C-04 the identity keypair was regenerated on every page load, so
a peer who reloaded the chat came back with a new identity key and the
other side had to treat it as an identity change and verify again. With
persistence a reload or reconnect inside the same room presents the same
identity key, and a verdict the other side gave for that key still applies
(see "SAS verdict binding" below).

**What the relay can learn about identity keys.** The handshake carries
the identity public key inside the AES-GCM envelope, but every 1:1 message
header carries `sig`, an ECDSA signature over fields that travel in clear
(`dh`, `pn`, `n`, `rc`). ECDSA public-key recovery (SEC 1, section 4.1.6)
turns any two such headers into the signer's identity public key. The
relay, or anyone who can read the relay's traffic, can therefore:

- recover each participant's identity public key in every 1:1 room;
- recognise the same participant across reconnects, reloads and repeated
  handshakes in that room, for as long as the room's keypair lives.

It cannot use the identity key to link rooms: a different room gets a
different keypair, independent of the first. Up to v0.9.2 one keypair was
shared by every room for 24 h, which let a passive relay link all the
1:1 rooms one browser opened that day (audit C-F2). Transport metadata
(IP address, login session cookie, timing) is a separate matter and still
lets the relay correlate connections across rooms.

### Symmetric Encryption

**Algorithm**: AES-GCM (Galois/Counter Mode)
- Key Size: 256 bits
- IV Size: 96 bits (12 bytes)
- Tag Size: 128 bits (16 bytes)
- Mode: Authenticated Encryption with Associated Data (AEAD)

**Usage**:
- Message encryption
- Image/media encryption
- Handshake key encryption

**Security Properties**:
- Confidentiality: Plaintext hidden from adversary
- Integrity: Tampering detected via authentication tag
- Authenticity: AAD binds ciphertext to context (room ID, sender ID, message number, message type, ratchet count, previous chain length)

**IV Generation**:
```
IV = crypto.getRandomValues(12 bytes)
```
IVs are generated using CSPRNG and never reused within a key's lifetime.

### Asymmetric Key Exchange

**Algorithm**: ECDH (Elliptic Curve Diffie-Hellman)
- Curve: P-384 (NIST secp384r1)
- Key Size: 384 bits
- Output: 384-bit shared secret (the x-coordinate), turned into 256-bit root and chain keys by HKDF-SHA256

**Usage**:
- Initial key exchange (handshake)
- DH ratchet key rotation

**Security Properties**:
- Perfect Forward Secrecy: Ephemeral keys are destroyed after use
- Key Agreement: Both parties derive identical shared secret

**Implementation Notes**:
- P-384 is implemented natively by WebCrypto in every supported browser, so the client needs no cryptographic library
- Up to v0.9.4 the curve was P-256. See "Curve Choice" below for why it changed and for what the change does not cover
- Keys marked non-extractable after import

### Digital Signatures

**Algorithm**: ECDSA (Elliptic Curve Digital Signature Algorithm)
- Curve: P-384 (NIST secp384r1)
- Hash: SHA-384
- Signature Size: 96 bytes, IEEE P1363 encoding (`r || s`, 48 bytes each), which is what WebCrypto produces and verifies; not DER

**Usage**:
- Identity key authentication
- Ephemeral key signing (MITM protection)

**Security Properties**:
- Non-repudiation: Only private key holder can produce valid signatures
- Integrity: Any modification invalidates signature

**Implementation Notes**:
- Private key made non-extractable after generation
- Public key remains extractable for peer transmission

### Curve Choice

Every elliptic-curve operation of the end-to-end protocols is on P-384:
the 1:1 handshake, the Double Ratchet, the identity signatures, and the
group protocol, which uses MLS ciphersuite 0x0007
(`MLS_256_DHKEMP384_AES256GCM_SHA384_P384`: DHKEM(P-384, HKDF-SHA384),
AES-256-GCM, SHA-384, ECDSA P-384). Releases up to v0.9.4 used P-256 and,
for groups, ciphersuite 0x0002 with AES-128-GCM.

**Why.** Advisories published in December 2026 told operators to leave the
256-bit elliptic curves (P-256 and the Curve25519 family) and, where an
elliptic curve stays in use, to use P-384 or larger. No attack on a 256-bit
curve had been published when this was written. The change was made
because it costs the client nothing but a few hundred bytes per handshake:
P-384 is native to WebCrypto everywhere.

**No interoperability with the old curve.** A client of this release
refuses a P-256 peer: the 1:1 handshake envelope is version 3 and a version
2 envelope is rejected by number, an envelope that claims version 3 with
65-byte keys is rejected on the key width, and a group refuses a KeyPackage
or a Welcome of another ciphersuite. Rooms live 24 hours at most and the
client is served by the site, so there is no population of old clients to
keep talking to.

**What this is not.** P-384 is an elliptic curve. It is not post-quantum:
a large quantum computer breaks it as it breaks P-256. A hybrid key
exchange with ML-KEM is the next step and is not in this release.

**What still uses P-256.** The signature of the release manifest that the
browser extension verifies (see "Client-Side Integrity Verification") is
ECDSA P-256 under the key built into the published extension. Replacing it
needs a new signing key and a new extension release, and is planned
separately. Until then the integrity check of the extension rests on a
256-bit curve.

**What the invite link already covers.** A broken curve alone does not open
a recorded conversation. In a 1:1 room the handshake public keys travel
inside AES-256-GCM under the bootstrap key of the invite link, and the root
key comes from the shared secret of those keys; in a group the PSK derived
from the link enters every epoch. An attacker needs the link as well as the
recorded traffic. The curve is what protects past messages against someone
who obtains the link later.

### Key Derivation

**Algorithm**: HKDF (HMAC-based Key Derivation Function)
- Hash: SHA-256
- Salt: Context-dependent (32 bytes)
- Info: Domain separation strings

**RFC Compliance**: RFC 5869

**Usage**:
- Root key derivation from ECDH output
- Chain key derivation for Double Ratchet
- Message key derivation

**Domain Separation Labels**:
```
"DoubleRatchet-Init-v1"      - Independent initial root + two chain keys
"DoubleRatchet-RootKey"      - Subsequent DH-ratchet root/chain derivation
"ChainRatchet"              - Chain ratchet progression
"MessageKey-{N}"            - Per-message key derivation
```

### Chain Ratchet

**Algorithm**: HMAC-SHA256 based KDF chain
- Chain Key Size: 256 bits
- Message Key Size: 256 bits

**Operations**:
```
// Message key derivation
MK_n = HMAC-SHA256(CK_n, "MessageKey-" || n)

// Chain progression
CK_{n+1} = HMAC-SHA256(CK_n, "ChainRatchet")
```

**Security Properties**:
- One-way: Cannot derive CK_n from CK_{n+1}
- Independence: Compromise of MK_n does not reveal MK_{n+1}

### SAS Generation (v5, current)

**Algorithm**: HKDF-SHA256
- Output: 96 bits (16 emoji from a 64-character alphabet, 6 bits per emoji)
- Also displayed as 24 hex characters (12 dash-separated byte pairs)

**Input binding**:
```
IKM        = sorted(Identity_PubKey_A_raw || Identity_PubKey_B_raw)   // 194 bytes for P-384
BLOCK_x    = Handshake_PubKey_x_raw || Ratchet_PubKey_x_raw           // both live ECDH keys, side x
transcript = SHA-256( sorted(BLOCK_A, BLOCK_B) )
salt       = roomId || "pinchat-sas-v5"                               // fixed for the room
info       = "SAS-display-v5" || transcript                           // session binding
```

**What changed vs v4 (P-384)**: nothing in the derivation. v5 runs it over
the P-384 keys of handshake v3 (97-byte keys instead of 65) under new
labels, so a v4 code and a v5 code can never be equal.

**What v4 changed vs v3 (handshake key separation)**: v3 bound a single
ephemeral ECDH key per side. Since handshake v2 there are two ephemeral keys
per side (a handshake key that derives S and is destroyed, and a ratchet key
that becomes the Double Ratchet DHs), so the transcript folds in BOTH. The
out-of-band code authenticates the entire handshake: any substitution
or corruption of either key on either side changes the SAS.

**What v3 changed vs v2 (audit H1)**: v2 derived the SAS from the identity
keys and roomId only. Both inputs are known to the relay BEFORE the
handshake starts, so a malicious relay running a double MITM could
grind two attacker-chosen identity keypairs OFFLINE until
`SAS_A == SAS_B`: a two-sided birthday search of roughly `2^36` over
the 72-bit space, precomputable across the 24h identity TTL. v3 closes
this in two ways:

1. *Transcript binding.* The info string folds in a hash of both live
   ECDH ephemeral public keys. The honest side's ephemeral key is fresh
   per handshake and not attacker-controlled in advance, so the grind
   must happen ONLINE, inside the 30-second handshake window.
2. *Wider output.* 96 bits lifts the residual (now online-only)
   birthday bound to roughly `2^48`, infeasible within a single
   handshake.

**Security properties**:
- *Session-bound.* The SAS authenticates the ephemeral keys that
  actually derive the root key, not merely the identity pair.
- *Fresh per handshake.* Because the transcript includes per-handshake
  ephemerals, the displayed code changes on every reconnect. The
  "verify once" UX is preserved by identity-key persistence plus a
  verdict bound to the verified key: confirming a code records the peer
  identity key it was computed for, a later handshake that presents the
  same key comes up verified, and any other key forces re-verification.
- *Domain-separated.* The `"pinchat-sas-v5"` salt tag and the
  `"SAS-display-v5"` info prefix separate this derivation from any
  other use of the same key material.
- *Symmetric.* Identity keys and ephemeral keys are each sorted
  lexicographically before concatenation/hashing, so both peers derive
  identical bytes regardless of who initiated the handshake.

### SAS Generation (v2, v0.3.x, retained for historical context)

**Algorithm**: HKDF-SHA256
- Output: 72 bits (12 emoji from a 64-character alphabet - 6 bits per emoji)
- Also displayed as 18 hex characters

**Input binding**:
```
IKM   = sorted(Identity_PubKey_A_raw || Identity_PubKey_B_raw)   // 130 bytes for P-256
salt  = roomId || "pinchat-sas-v2"                               // fixed for the room
info  = "SAS-display-v2"                                         // domain separation
```

**Security properties**:
- *Stable.* The SAS is a function of `(IK_A, IK_B, room_id)` only. Two
  honest peers who retain their identity keypair across a reconnect
  derive the same emoji code on every handshake - no per-handshake
  nonces or timestamps are mixed into the salt. Identity persistence
  (IndexedDB, 24 h TTL) keeps both identity keys alive for that window,
  so a user who verified the code once does not face a different code
  on the next page load. This eliminates the pre-v0.3.0 problem where
  the SAS changed every reconnect and users learned to skip.
- *Domain-separated.* The literal `"pinchat-sas-v2"` tag in the salt
  prevents collisions with any other HKDF use of the same identity-key
  pair (future safety-number computations, alternative display formats,
  protocol-v3, ...). The `"SAS-display-v2"` info string adds a second
  layer of context separation in the HKDF expand stage.
- *Symmetric.* Both peers sort the two identity public keys
  lexicographically before concatenating, so the IKM bytes - and thus
  the SAS output - are identical regardless of who initiated the
  handshake.
- *Grinding-resistant within a static identity.* 72 bits of output
  defeats commodity GPU brute force at the timescale of a verification
  window. On an RTX-4090-class card SHA-256 throughput is ~5 GH/s,
  HKDF-SHA256 with one expand block is ~3 SHA-256 ops per derivation,
  so ~1.6 billion SAS candidates per second per GPU. A birthday-style
  collision search on a 72-bit space requires ~`2^36` derivations per
  pool, i.e. ~43 seconds per pool * two pools = ~90 s of pure SHA work.
  This is borderline but assumes the attacker can mint arbitrary
  identity public keys at the same rate - which they cannot, because
  forging a SAS match requires also finding ECDSA keypairs whose
  raw exports hash into the target SAS. ECDSA keypair generation is
  ~10000× slower than a SHA-256 op on a GPU, so the practical wall
  time is hours-to-days, not seconds. 96 bits / 16 emoji would push
  this to "intractable" but the UX cost is significant; 72 bits
  is the chosen balance.

*Superseded in v0.4.0*: audit H1 showed that the relevant attack is a
two-sided birthday search over attacker-chosen identity keys, fully
precomputable offline against the v2 inputs (both are known to the
relay before the handshake). The ECDSA-keygen cost argument above
mitigates but does not eliminate that search within the 24h identity
TTL. v3 (since superseded by v4 and v5, see above) therefore binds the live handshake transcript AND
widens the output to 96 bits. This section is retained as the record
of the v0.3.x design.

**Why HKDF and not PBKDF2 (rationale, deferred-audit response):**
PBKDF2 is a *password stretcher*. It is the correct tool when the input
is a low-entropy human-chosen secret and the goal is to make brute force
expensive. The SAS inputs are uniformly-random elliptic-curve public keys - high
entropy, zero password character - and the goal is deterministic
display-byte derivation. HKDF is the keyed-PRF construction designed
for exactly this. The pre-v0.3.0 path used PBKDF2 with 100 000 iterations,
spending ~30-100 ms per derivation to slow down an attack that could
not benefit from iteration count (any attacker who can grind PBKDF2
faster than the user can also grind HKDF faster, and the per-derivation
cost differential doesn't tilt the balance in either direction when
the search space is the bottleneck). The 100K iterations were paying
cost for no security property. v0.3.0 drops them.

### SAS Generation (v1 - pre-v0.3.0, retained for historical context)

The pre-v0.3.0 SAS used PBKDF2-SHA256 with 100K iterations, a 48-bit
output (8 emoji), and a salt that incorporated `roomId || sorted_nonces
|| sorted_timestamps`. The per-handshake nonces and timestamps made the
SAS change on every reconnect even when both peers retained the same
identity keypair, which trained users to skip verification - exactly
the failure mode the SAS is supposed to prevent. v0.3.0 dropped the
per-handshake material, widened to 72 bits, and switched to HKDF (see
above). Pre-v0.3.0 clients still ship the old construction; mixed-version
chats will display different codes on each side until both endpoints
update.

---

## Security Properties

### Perfect Forward Secrecy (PFS)

**Definition**: Compromise of long-term secrets does not compromise past session keys.

**Implementation**:
1. Ephemeral ECDH keys generated per session
2. Chain ratchet derives unique key per message
3. Message keys deleted immediately after use
4. Chain keys ratcheted forward (one-way)

**Guarantee**: An attacker who captures ciphertext and later obtains all current keys cannot decrypt historical messages.

### Post-Compromise Security (PCS)

**Definition**: System automatically recovers security properties after key compromise.

**Implementation**:
1. DH ratchet triggered on communication direction change
2. New ECDH keypair generated on every receive-side ratchet
3. New root key derived from fresh DH output
4. Both chains re-initialized

**Guarantee**: If an attacker copies the current session state, security is
restored after one full round trip, not after the next DH ratchet. The copy
includes the victim's current DH private key, so the peer's next ratchet
step is derived against a key the attacker holds and that whole chain stays
readable, as does the rest of the victim's current sending chain. The
victim's next receive-side ratchet generates a fresh keypair the attacker
does not have: from that point the victim's messages are unreadable, and the
peer's following ratchet step closes the other direction. Recovery therefore
needs both endpoints to send at least once after the compromise; an idle
direction stays exposed until it does. This is inherent to the Double
Ratchet design and matches the Signal specification.

### Zero Knowledge Architecture

**Server Guarantees**:

| Property | Guarantee |
|----------|-----------|
| Message Content | Never accessible (client-side encryption) |
| Encryption Keys | Never transmitted (URL fragment) |
| User Identity | Randomized per-connection UUID. The 1:1 identity public key is recoverable from header signatures, but it is generated per room |
| Cross-Room Correlation | Not through PinChat identifiers or keys (fresh UUID and fresh identity key per room). Still possible through transport metadata: IP address, login session cookie, timing |
| Historical Data | None (RAM-only storage) |

### Authenticated Encryption

**AAD (Additional Authenticated Data) Binding**:
```
AAD = TLV_encode([
    ROOM_ID,
    SENDER_ID,
    MESSAGE_NUMBER,
    MESSAGE_TYPE,
    RATCHET_COUNT,
    PREVIOUS_CHAIN_LENGTH
])
```

**Protection Against**:
- Cross-room replay attacks
- Message reordering attacks
- Sender impersonation

---

## Known Limitations and Design Trade-offs

### JS Memory Zeroization is Best-Effort

PinChat overwrites some raw key material with `Uint8Array.fill(0)` and leaves the rest to the garbage collector. Where `fill(0)` runs it is still a best-effort mitigation: JavaScript engines (V8, SpiderMonkey) do not guarantee that copies made by the engine are zeroed or that the GC reclaims them promptly. A memory dump of the browser process may still recover key material.

**Overwritten with `fill(0)`:**
- the previous root key, on every DH ratchet step (send side and receive side);
- the initial ECDH shared secret, once the Double Ratchet is initialised;
- the root key and both chain keys when the ratchet is destroyed (`DoubleRatchet.destroy()`, which calls `ChainRatchet.reset()`). This runs on every session teardown: peer departure, handshake restart, SAS mismatch;
- the final temporary chain-key copy used to derive a message key;
- the MLS PSK derived from the invite key, when the bootstrap key is dropped.

**Not overwritten, only released to the garbage collector:**
- the previous chain key on each symmetric ratchet step: `ChainRatchet.ratchet()` replaces the reference to the old buffer and does not zero it;
- the chains a DH ratchet step replaces;
- the raw message-key bytes, which exist briefly as HMAC output before they are imported as a non-extractable AES-GCM `CryptoKey`;
- the copies of the root key and chain keys that every encryption and decryption takes as a rollback snapshot;
- HKDF outputs and the intermediate chain-key copies made when deriving a key several steps ahead;
- the raw invite-key bytes decoded from the URL fragment (the fragment itself stays in `sessionStorage`, see "Bootstrap Key Temporarily Stored in `sessionStorage`" below).

**What does help:**
- Identity private keys are created with `extractable: false` - WebCrypto's opaque `CryptoKey` objects cannot be exported or read by JS via `exportKey`. The same holds for the ECDH private keys and for message keys, which exist as non-extractable `CryptoKey` objects.
- Old chain keys and message keys stop being reachable from page scripts as soon as the ratchet moves past them, even where their buffers are not overwritten. Skipped message keys are the exception: they stay in the skipped-key store until used or pruned.

**Recommendation:** Use incognito/private mode for sensitive chats. Close the tab immediately after the conversation ends. Do not use PinChat on shared or potentially compromised devices.

---

### Server-Side Anti-Replay is Advisory, Not Authoritative

The server maintains a per-room set of SHA-256 hashes of received encrypted payloads (bounded at `REPLAY_CACHE_MAX_PER_ROOM`, default 1 000 entries - see `src/config.rs`). If a ciphertext is resent verbatim, the server drops it.

**Limitation:** AES-GCM with a random 96-bit IV produces a different ciphertext for every encryption of the same plaintext, so identical ciphertexts are already an extremely strong indicator of a replay attack. The *authoritative* replay protection is the Double Ratchet's monotone message counter `n` (checked client-side against the AAD). The server-side hash check is a defense-in-depth layer that complements, but does not replace, the cryptographic guarantees of the protocol.

**Implication:** A server memory dump reveals whether a given ciphertext has been seen in a room, but not its plaintext. This is a metadata observation, not a confidentiality breach.

---

### SAS Verification is Optional - Skipping Enables Operator MITM

Short Authentication String (SAS) verification is the mechanism by which users confirm that no man-in-the-middle has replaced their peer's ECDH identity key during the handshake. When both participants compare and confirm the emoji codes match, the session is authenticated end-to-end.

**If SAS is skipped:** the chat is encrypted, but not authenticated against the server operator. The server (or anyone with full relay access) could have substituted both parties' identity public keys with its own at the ECDH exchange step, establishing a session it can decrypt. The ECDSA signatures on the DH ratchet keys only prove self-consistency of those keys - they do not prove ownership by the expected human peer. Only SAS ties the cryptographic identity to a real-world identity.

**SAS verdict binding:** confirming a code records the 97-byte peer identity public key that code was computed for (`IdentityKeyManager.markSASVerified`). The verdict is not a flag: `isSASVerified()` holds only while the peer presents those same bytes. Every completed handshake is judged against them, however the previous session ended (a relay-forged `userleft`/`userjoined`, a handshake timeout, a reconnect or a failed handshake), so none of those can carry "verified" over to a different identity key. A different key after a verification produces an explicit identity-change warning, locks the composer, keeps inbound ciphertext in quarantine as for a first verification, and refuses "skip" until the user confirms the new code or declares a mismatch. Up to v0.9.2 the verdict was a boolean, and a handshake timer left armed by a discarded attempt let a relay that knew the link tear down a verified session without arming the identity comparison; the next handshake, answered with the relay's own identity key, came up "verified" (audit C-F1). Handshake timers are now stopped with the attempt they belong to, and a timer that fires for an attempt that is no longer current does nothing.

**A confirmation names its code:** the "They match" button passes the code the modal is showing, and a confirmation is accepted only for the code on screen. If the session, and with it the code, changes while a decision is outstanding (for example because the relay tore the session down and another handshake replaced it), the modal and the chat both say that the code changed, and the next confirmation asks once more, naming the code now shown. Up to v0.9.2 the click verified whatever session was current when it arrived (audit C-F3).

**Current UX:** while the SAS decision is pending, the composer is locked and inbound application ciphertext is kept in a bounded quarantine without being decrypted or rendered. Verification releases it in arrival order. Each quarantined frame keeps its local arrival time, and the five-minute message-age guard (sender timestamp against arrival) is measured at that time, so the minutes spent comparing the code do not expire the messages; up to v0.9.2 it was measured at release, and every message that had waited more than five minutes was dropped as a "late-join replay" (audit C-F4). A message that is already more than five minutes old when it arrives is still rejected, after the ratchet has consumed its key: it can never become acceptable later, and discarding the key keeps forward secrecy. Explicitly confirming the skip sets `sasVerificationStatus = 'skipped'`, releases the quarantine, and displays a persistent "Key verification skipped - connection security not confirmed" indicator. This is a deliberate usability trade-off: the unsafe state requires an informed user choice rather than occurring silently.

**Recommendation:** Always complete SAS verification for sensitive conversations, especially with new contacts. Never skip SAS if you received the room link from an untrusted channel.

**Claim matrix.** Different user actions place the session in different security states. The headline "end-to-end encrypted" claim does not survive uniformly across all of them:

| Configuration | Effective property | What can the relay see / do? |
|---|---|---|
| SAS verified + integrity extension installed | Double-Ratchet AEAD over a client protected by a packaged hash-only script CSP and checked against a signed manifest. Peer identity confirmed out of band. **No external crypto audit.** | Relay sees ciphertext only. Arbitrary injected scripts are blocked before execution; remaining delivery risks include altered HTML abusing trusted-code bugs. |
| SAS verified, no integrity extension | Double-Ratchet AEAD. Peer identity confirmed out of band. | Relay sees ciphertext only, but can serve modified JS on the next page load and read everything from that moment forward - undetected. |
| SAS skipped | Double-Ratchet AEAD - **encryption is still active**. Peer identity has not been confirmed. | Relay can mount an active MITM at handshake time by substituting identity keys for both peers, establish two ratchets it owns, and read/modify everything in plaintext. |

The phrase "the server cannot read your messages" is only true in the first two rows. In the third row the chat is *encrypted* but *not authenticated against an active server operator*. Avoid promising the absolute version of the claim in user-facing copy.

---

### Bootstrap Key Temporarily Stored in `sessionStorage` During Login Redirects

The bootstrap key is normally kept only in the URL fragment (`#key=<base64url>`), which browsers do not include in HTTP requests (RFC 3986 §3.5), keeping it server-blind. However, if an authenticated session expires mid-navigation (HTTP 401), PinChat stores the fragment in `sessionStorage` so it can be restored after login completes:

```
sessionStorage["pinchat_hash:/static/chat.html?room=<room_id>"] = "#key=<base64url_key>"
```

The room ID is part of the key, so the stash is used only by the room the
invite link named.

**Exposure windows** - there are two paths that put the bootstrap key into `sessionStorage`:

1. **Login-bounce path** (`static/js/login-stash.js`): triggered when an unauthenticated user clicks an invite link and the server redirects to `/login`. The fragment is moved to `sessionStorage` so it can be restored after the login round-trip. A 5-minute `setTimeout` safety net fires on `/login` to clear an abandoned stash; on successful post-login restore the chat page consumes and overwrites the stash.

2. **Direct path** (`static/js/crypto.js` `extractKeyFromURL`): on a normal authenticated invite-link open, the fragment is read once, used to import a non-extractable `CryptoKey`, then written back to `sessionStorage` while the URL bar is scrubbed via `history.replaceState`. The stash lives for the lifetime of the tab. This is an **accepted trade-off**: the stash is required by `copyLink()` (v0.2.4) to reconstruct the shareable URL after the URL bar scrub, and by `resetToBootstrapKey()` for handshake-retry resilience. `sessionStorage` is tab-scoped and auto-cleared by the browser on tab close.

**Risk:** any same-origin JavaScript executing during the exposure window (e.g., an XSS that bypassed the strict CSP, or a hostile browser extension running in the page) can read the raw key bytes from `sessionStorage`. The bootstrap key derives only the initial ECDH handshake AEAD - not message content (which is protected by the Double Ratchet chains established after the handshake). However, capture of the bootstrap key plus the initial handshake ciphertext allows recovery of the ECDH public keys and from there the session key; the SAS verification step is the only defense against that recovery in the absence of identity-key persistence.

**Mitigations in place:**
- `sessionStorage` is scoped to the tab (not shared across tabs or persisted after the tab closes)
- Imported `CryptoKey` is non-extractable; only the raw fragment in `sessionStorage` is plaintext-readable
- Strict CSP with no inline scripts and SRI on every external script (`hashes.json.signed`) bounds the XSS surface
- `sessionStorage.removeItem` is called immediately on post-login key restoration (login-bounce path)
- A 5-minute `setTimeout` on the login-bounce path clears an abandoned `/login` stash
- The direct-path stash is **not** actively scrubbed during the session: this is a deliberate trade-off documented above

---

### Removing a Group Member is Not a Ban

In a group room the creator commits an MLS Remove when a member's connection
is gone and the member does not answer a liveness challenge. The Remove does
what MLS promises: the removed leaf cannot read the epochs that follow, and
messages sent with its old keys are rejected.

It does not keep the person out. A group room follows the same rule as every
other room, the link is the capability to join. Whoever still holds the link
can come back as a new participant, present a fresh KeyPackage, and is added
to the next epoch by the creator's client like any other arrival. There is no
list of excluded identities, and group members carry no identity beyond the
keys of their current session that such a list could name.

**Mitigation**: treat removal as "this session left", not as "this person is
excluded". To exclude someone who has the link, end the room and create a new
one, and share the new link only with the people who should be in it.

### Relay Memory: Admission, Budgets and What Is Left

The relay admits a bounded number of connections, before the WebSocket
upgrade and after it, and what it holds for messages in transit does not
depend on how many connections there are or on what they have carried before:

| What | Bound |
|------|-------|
| HTTP connections before the upgrade | `MAX_HTTP_CONNECTIONS` (256) in all, `MAX_HTTP_CONNECTIONS_PER_ADDRESS` (32) for one client address, four times that for one IPv6 /48; a trusted proxy's connections count in the total only. Beyond the total the relay accepts nothing until a connection ends, and new connections wait in the kernel's queue; beyond the address limit a new connection is closed at once. 10 seconds for the TLS handshake and for each request head, counted from the moment the connection is idle; a head may take 32 KiB (431 beyond). 60 seconds for the connection, then 30 for the request in progress; a trusted proxy's connection is closed only after 75 seconds without a request. Request bodies up to 16 KiB. HTTP/1.1 only. An upgraded connection gives its slots back and is counted as a WebSocket connection from then on (see `src/http_server.rs`) |
| WebSocket connections | `MAX_WS_CONNECTIONS` (400) in all, `MAX_WS_CONNECTIONS_PER_ADDRESS` (50) for one client address, four times that for one IPv6 /48. A connection holds its slot from the moment its upgrade is accepted to the end of its closing handshake. An upgrade beyond a limit is refused before anything is allocated for it, with 503 (relay) or 429 (address) and `Retry-After`, and its single-use token is not spent; the token and room endpoints give the same answer before the proof of work |
| Messages being received, from 64 KiB | 32 MiB in all, 8 MiB for the connections of one client address. A connection that finds no room stops reading its socket until there is some |
| Messages being received, above 4 KiB and below 64 KiB | 8 MiB in all, 2 MiB for one client address, apart from the large ones so that pictures cannot starve them |
| Messages being received, up to 4 KiB | 4 KiB a connection, besides its 4 KiB read buffer |
| A message that is never finished | 90 seconds from its first frame; control frames sent in between do not extend it. Its connection is then closed with 1008 |
| Frames being relayed | 4 MiB a room, 8 MiB a client address, 32 MiB in all, of which frames of 64 KiB and more may take 24 MiB, counted until the frame has been written to every receiver. A write has 30 seconds. A message, picture or group control that finds no room waits for up to 30 seconds, then its sender's connection is closed with 1013; a handshake frame is dropped instead. The joins and leaves the relay announces itself are counted but never refused (see below) |
| Ordered MLS control log | 2 MiB a room, 8 MiB for the controls of one client address, 32 MiB in all. Of a room's 2 MiB and 256 entries, 128 KiB and 32 entries are kept for its joins and leaves, which the 32 MiB never refuses |
| Kernel buffers of a connection | fixed at 64 KiB in each direction, which the kernel counts twice: at most 256 KiB a connection |
| Password checks | two at a time, about 46 MiB each |
| A message while it is parsed and written out again | up to two copies of it, on one worker thread at a time |
| Replay cache of a room | `REPLAY_CACHE_MAX_PER_ROOM` (1000) entries, about 137 KB when full |
| KeyPackage references a group has consumed | 1024, about 133 KB when all are in |

The joins and leaves of a room are what its members, and in a group the
order of its controls, rely on to know who is there. A full budget used to
drop them in a one-to-one room and close a group, because the group's order
of controls could no longer say who was a member, so a moment of pressure
anywhere on the relay could end an unrelated group. They are no longer
refused by the broadcast budgets or by the 32 MiB of the control log; they
are counted, so client frames find less room while they are there. They are
small, about 130 bytes, and few: in the broadcast budgets at most one for
each slot of a room's ring and one for each receiver that is writing one,
about 11 KiB a room; in the control log at most what a room's own log holds.
Only a room's own log can refuse one, and the group is then closed.

A member that reconnects first replays the controls it missed, in windows
it has to acknowledge one by one. It holds nothing of what its room sends
meanwhile: its live subscription starts once the replay is acknowledged, and
the controls sent in between reach it from the log. It used to hold every
frame of the room for as long as it took to acknowledge, up to a minute for
each window, beyond the 30 seconds a write may take.

Measured on one CPU, in a 512 MiB scope without swap, behind nginx with TLS
(load generator, proxy and relay on one machine): an idle connection costs
the relay about 22 KB; one whose peer keeps sending while the relay waits
adds up to about 120 KB in the kernel, one whose peer stopped reading about
45 KB. At the defaults, with about 360 one-to-one rooms holding full replay
caches, 40 groups of 10 filling the connection limit with about 12 MiB in
their control logs, and then receivers that stopped reading while pictures
were sent to them, unfinished 1 MiB messages and password checks, all at
once, the relay's memory (cgroup peak, kernel sockets included) reached
about 200 MB. Before admission control and these budgets, 10000
connections that each sent the first 63 KiB of a message killed it at
512 MB within a second; now 400 of them are admitted, the rest refused, and
the relay stays at about 50 MB.

What a 512 MiB ceiling is sized for, at `MAX_TOTAL_ROOMS=500` and the
defaults above: about 230 MB for the budgets, the password checks and the
copies of one worker thread; about 135 MB for 500 rooms at their limits
(groups; one-to-one rooms take half); about 115 MB for 400 connections at
their worst. That leaves a margin of about 60 MB. Raising
`MAX_WS_CONNECTIONS` or `MAX_TOTAL_ROOMS` takes from that margin, at about
290 KB a connection and 270 KB a group room.

HTTP connections before the upgrade come on top of that. Measured with the
relay terminating TLS itself, on one machine (RSS of the relay and the
kernel's queues on its side of the sockets): an idle connection costs about
30 KB; one whose peer asked for the largest static file and stopped
reading about 330 KB, and about 490 KB with a further request queued
behind it, nearly half of it in the kernel. At the defaults that is up to
about 120 MiB, more than the margin above, held for at most 90 seconds by
each connection. A relay that terminates TLS itself on a 512 MiB host and
has to withstand that should lower `MAX_HTTP_CONNECTIONS`. Behind a reverse
proxy with nginx's defaults the proxy reads the relay's responses into its
own buffers and passes a request body on only once it is complete, so the
relay's side of those connections should not fill this way (not
measured). Before these limits, 300 connections that each
sent 400 KB of a request head and 300 that sent nothing after their TLS
handshake took 125 MiB and were all still open 70 seconds later; the same
from one address now gets at most 32 connections at a time, takes
about 2 MiB, and nothing of it is left after 15 seconds.

What is not covered by any of these limits:

- **Per-address state.** Rate-limit buckets and the shares above are kept
  for every address seen recently; 100000 distinct addresses took about
  70 MB. Behind a reverse proxy the addresses are those of real clients,
  so this takes a botnet, not a crafted header.
- **Sockets the relay has closed.** A connection closed while data is still
  queued for a peer that does not read keeps its send buffer (64 KiB,
  counted twice) in the kernel until the kernel gives up on it, outside the
  connection limit. Reconnecting is bounded by `WS_CONN_BURST_SIZE`.
- **The proxy and the host.** nginx and the kernel of the host have limits
  of their own, shared by every site on the host, and with their defaults
  they give out before the relay's: on a 1 GB host nginx's 768 connections
  hold fewer than 400 proxied WebSocket connections, all TCP buffers
  together get about 80 MiB (`net.ipv4.tcp_mem`) and every connection is
  slowed above 53 MiB, and the connection tracking table holds 8192
  connections. Measured on a machine built like such a host, 380
  legitimate connections exchanging pictures through nginx's defaults lost
  most of their pictures, and 3000 connections opened in a loop from 30
  addresses cut every service off, SSH included. docs/reverse-proxy.md has
  the settings that fixed both and what they leave: clients that stop
  reading can still fill the host's TCP memory, with hundreds of
  connections instead of a few dozen.

What remains possible:

- **A few addresses can hold up everyone.** Eight addresses (or two IPv6
  /48s) can hold every connection slot, and four can fill the broadcast and
  inbound budgets with frames their own receivers do not read. New
  connections are then refused, or messages of other rooms wait; text and
  group controls keep a quarter of the broadcast budget that pictures
  cannot take, and messages up to 4 KiB are never kept waiting by the
  inbound budget. Rate limits, proof of work and the login gate raise the
  cost of holding them; they do not remove it.
- **A shared address is shared.** All clients behind one address (a
  household, an office, a carrier's NAT) share its 50 connections.
- **HTTP connections before the upgrade can be held too.** Eight
  addresses (or two IPv6 /48s) can hold all of them; new connections then
  wait in the kernel's queue until one of those ends, at most 90 seconds
  after it was accepted. The clients behind one address share its 32, and
  a browser opens up to six while it loads a page and keeps them for 10
  seconds; one beyond the 32 is closed at once.
- **A receiver must keep up.** A member who cannot take a frame within 30
  seconds is disconnected, and with the largest image allowed that is a
  link of about 1 Mbit/s. Until then the frame holds its room's budget, so
  the room relays at the pace of its slowest connected member.
- **Bursts of pictures queue up.** When every member of 50 full groups sent
  a 2 MiB image at the same moment, on one core of a recent desktop CPU,
  all of them arrived, the slowest after 2.3 seconds, the whole burst in
  93 seconds. A burst that keeps a frame waiting beyond 30 seconds costs
  its sender the connection (1013). On a virtual CPU without AES
  instructions, like that of a small hosted server, the proxy's TLS
  encryption of every receiver's copy costs more than the relay itself
  (see docs/reverse-proxy.md).
- **A receiver may fall 64 messages behind its room.** A room hands its
  messages to each receiver through a ring; a receiver further behind than
  the ring holds is disconnected (1008), its browser reconnects, and what
  the room sent meanwhile is lost to it. A receiver writes one message at a
  time, so it falls behind while it writes a picture or when the members
  of a group send at the same moment. The ring held 8 messages until this
  release; on a machine built like a small hosted server (one virtual
  CPU), that disconnected 19 of 20 members when all of them sent a message
  at the same moment, and 166 of 380 connections in 19 full groups
  exchanging pictures. With 64, nobody was disconnected in those tests or
  under the expected load; the furthest any receiver fell behind was 42
  messages. Messages leave the ring as soon as every receiver has written
  them, and those waiting are counted against the broadcast budgets above,
  so the length of the ring does not raise the memory bound; its slots
  take about 1 MiB for 500 rooms.
- **A group closes when its order breaks.** A group is closed, not kept
  with a membership its members cannot agree on, when its own control log
  cannot take a join or leave, when its creator is evicted, and when its
  creator does not come back within the reconnect grace period
  (`WS_RECONNECT_GRACE_SECS`, 20 seconds). Members that stop acknowledging
  controls are evicted before they can fill that log.
- **Reaching the memory ceiling ends every session.** If the relay is
  killed at the ceiling it restarts empty: rooms and connections are gone.
  No message content is exposed by that, and none was stored.

## Attack Surface Analysis

### Transport Layer

| Component | Protection | Attack Vector | Mitigation |
|-----------|------------|---------------|------------|
| TLS 1.2 and 1.3 | Transport encryption | Downgrade attacks | HSTS header (1 year) |
| Certificates | Server authentication | Certificate spoofing | Certificate pinning (recommended) |
| WebSocket | Persistent connection | Connection hijacking | JWT token authentication |

### Application Layer

| Component | Protection | Attack Vector | Mitigation |
|-----------|------------|---------------|------------|
| CSP | Script injection | XSS attacks | Strict CSP (no inline scripts) |
| X-Frame-Options | Clickjacking | UI redressing | DENY policy |
| Cookies | Session hijacking | CSRF | HttpOnly, Secure, SameSite=Strict |
| Rate Limiting | DoS protection | Resource exhaustion | IP-based + PoW |

### Cryptographic Layer

| Component | Protection | Attack Vector | Mitigation |
|-----------|------------|---------------|------------|
| Bootstrap Key | Key exchange | Key interception | URL fragment (never sent to server) |
| Identity Keys | MITM attacks | Key substitution | ECDSA signatures + SAS verification |
| Session Keys | Message confidentiality | Key compromise | Double Ratchet (PFS + PCS) |
| IV/Nonce | Encryption safety | Nonce reuse | CSPRNG, unique per message |

### Server-Side

| Component | Protection | Attack Vector | Mitigation |
|-----------|------------|---------------|------------|
| Memory | Data persistence | Memory dumps | No keys stored, auto-cleanup |
| Swap | Data held in memory reaching a disk | Host swap device | `docker-compose.yml` gives the container a memory ceiling and no swap; the reverse proxy and the rest of the host are for the operator to configure, and nothing here covers them |
| Relay memory | Availability | Many connections, slow or partial requests, large frames, receivers that do not read, many uploads at once | Connection limits (relay, address, IPv6 /48) on HTTP connections and again before the upgrade, timeouts and size limits on requests, byte budgets for messages coming in and frames going out, fixed socket buffers; see "Relay Memory: Admission, Budgets and What Is Left" |
| Logs | User privacy | Log analysis | PRIVACY_MODE=strict (start-up notices and error messages only, written without addresses, identifiers or request data) |
| IP Addresses | User tracking | IP logging | HMAC-hashed IPs (for IPv6, of the /64 and the /48) in the rate limiter and, while a connection is open, in the relay's per-address connection counts and share of the broadcast budget; memory only |

---

## Client-Side Integrity Verification

### The Server Compromise Problem

Even with end-to-end encryption, web applications face a fundamental trust issue: users must trust that the server delivers unmodified JavaScript code. A compromised server could serve malicious code that:

- Exfiltrates encryption keys before they're used
- Sends plaintext to a third party before encryption
- Weakens cryptographic parameters
- Bypasses SAS verification

This is known as the "JavaScript delivery problem" and affects all web-based E2E encryption systems.

### Browser Extension Solution with SRI

PinChat provides browser extensions for Chrome and Firefox that combine a
**preventive hash-only CSP**, **Subresource Integrity (SRI)**, and signed
manifests.

#### Why SRI?

An extension that only fetches files separately and compares hashes is open to split serving: the server can recognise the extension's requests (headers, cookies, timing) and answer them with clean files while the browser gets something else. For script execution this is closed by making the browser itself enforce the signed hashes:

1. Declarative Net Request replaces the response CSP of the navigation before parsing
2. Each known page permits only its signed script hashes; unknown paths, and any other port of the same host, permit no scripts
3. HTML files contain hardcoded `integrity="sha256-..."` attributes
4. Browser refuses to execute modified script bytes
5. Extension checks the elements in the DOM, and a separately fetched copy of every file, against the signed manifest
6. Manifest is signed and hosted on GitHub (out of the application server's control)

Step 5 is still a separate fetch. For scripts that does not matter, because steps 1 to 4 bind what runs. For the HTML document it does, which is why that copy is never counted towards a positive state. In Firefox the extension additionally holds the navigation response itself and compares its bytes with the signed hash before the parser sees them. In Chromium no API allows that. See "Security Properties" below.

#### Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    SRI-BASED INTEGRITY VERIFICATION                     │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│   GitHub Repository                    pinchat.im Server                │
│   (Out-of-band source)                 (Potentially compromised)        │
│   ┌──────────────────┐                 ┌──────────────────────────────┐ │
│   │hashes.json.signed│                 │  HTML with SRI attributes    │ │
│   │ ┌──────────────┐ │                 │  <script src="app.js"        │ │
│   │ │ file hashes  │ │                 │   integrity="sha256-ABC..."> │ │
│   │ │ + signature  │ │                 └──────────────┬───────────────┘ │
│   │ └──────────────┘ │                                │                 │
│   └────────┬─────────┘                                │                 │
│            │                                          │                 │
│            │ 1. Fetch signed                          │ 2. User visits  │
│            │    manifest                              │    page         │
│            ▼                                          ▼                 │
│   ┌─────────────────────────────────────────────────────────────────┐   │
│   │                      BROWSER EXTENSION                          │   │
│   │  ┌─────────────────┐    ┌─────────────────┐    ┌─────────────┐  │   │
│   │  │ 2. Verify       │    │ 3. Content      │    │ 4. Compare  │  │   │
│   │  │    ECDSA        │──▶│    script reads │───▶│    DOM SRI  │  │   │
│   │  │    Signature    │    │    actual DOM   │    │    vs       │  │   │
│   │  └─────────────────┘    └─────────────────┘    │    Manifest │  │   │
│   │                                                └──────┬──────┘  │   │
│   └────────────────────────────────────────────────────────┼────────┘   │
│                                                            │            │
│   ┌────────────────────────────────────────────────────────┘            │
│   │                                                                     │
│   ▼                                                                     │
│   ┌─────────────────────────────────────────────────────────────────┐   │
│   │                        BROWSER ENGINE                           │   │
│   │  ┌─────────────────────────────────────────────────────────┐    │   │
│   │  │ 5. SRI Enforcement: Browser blocks any JS/CSS where     │    │   │
│   │  │    file hash ≠ integrity attribute hash                 │    │   │
│   │  └─────────────────────────────────────────────────────────┘    │   │
│   └─────────────────────────────────────────────────────────────────┘   │
│                                                                         │
│            ┌──────────────────────┬──────────────────────┐              │
│            ▼                      ▼                      ▼              │
│   ┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐     │
│   │   ✓ VERIFIED    │    │  ⚠ SRI MISSING │    │  ⚠ SRI MISMATCH │     │
│   │   All checks    │    │  Extension      │    │  Extension      │     │
│   │   passed        │    │  warns user     │    │  warns user     │     │
│   └─────────────────┘    └─────────────────┘    └─────────────────┘     │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

#### Cryptographic Components

| Component | Algorithm | Purpose |
|-----------|-----------|---------|
| Hash Algorithm | SHA-256 | File integrity verification |
| Signature Algorithm | ECDSA P-256 (not yet moved to P-384, see "Curve Choice") | Hash list authentication |
| Key Distribution | Embedded in extension | Trust anchor for signature verification |

#### Security Properties

The extension keeps one state per page and per tab. Green ("verified") means
that the bytes of the page were compared with the signed hash before the
browser parsed them and that the script policy is in force. Only Firefox can
do that. In Chromium the best state is "partially verified": only signed
scripts can run, the page itself is not attested. `extensions/README.md`
describes every state and what each may be based on.

**What This Protects Against, in both browsers**:
- Server compromise serving malicious JavaScript, including when the server
  detects the extension and serves it clean files: the script policy makes
  the browser refuse any script whose hash is not signed. The policy of
  every page is built from the signed manifest, which lists the scripts each
  page loads; the copy packaged with the extension applies until a manifest
  has been verified
- Inline scripts and inline event handlers in altered HTML
- A redirect of an invite link to another origin, which would hand the key
  in the URL fragment to that origin: a document navigation on the site
  whose address carries a fragment may only be redirected to the site. One
  without a fragment may also be redirected to the project's release page
  or to the two extension stores, which is where the site's own extension
  links lead, and nowhere else
- A redirect to another port or scheme of the same host
- A service worker registered before the extension was installed answering
  navigations with content of its own: such a document is stopped, the
  worker is removed and the page is reloaded from the network
- A stylesheet attached through a `Link` response header

**Additionally, in Firefox**:
- Altered HTML of any kind. The body of every document navigation on the
  site is held, hashed and compared with the signed hash, and only then
  released to the parser. Anything else is replaced by a block page

**What This Does NOT Protect Against**:
- **Altered HTML in Chromium.** Manifest V3 gives an extension no access to
  the body of a navigation response, and a second download proves nothing.
  The state shown is "partially verified", never "verified". What a server
  can do with markup alone is limited by the client, not by the extension:
  the pages that run the application carry no application markup, the
  client-side framework reads directives only from signed templates (it is
  given a directive prefix that served markup cannot name), and the body the
  parser built is replaced, before the framework starts, by one that holds
  only what the signed templates mounted, so that a shadow root declared in
  the served markup goes with it. Up to v0.8.6 a single served element with
  a binding attribute made the signed framework send a value held by the
  application to the server. What remains: served markup, a declared
  shadow root included, is displayed until the page has been parsed, and a
  page served without the framework runs no application but can show
  anything. No page but the login page may submit a form, so a served form
  cannot post what is typed into it
- Unsigned same-origin stylesheets in Chromium: detected, in the page and in
  shadow trees, shown as a failure, not blocked. A shadow tree that existed
  while the page was parsed makes the page "unverifiable" in Chromium, since
  nothing in it can be attested
- A `<meta http-equiv="refresh">` in the page is no HTTP redirect, and no
  policy blocks it. The extension stops the document when it finds one,
  which cancels the refresh
- The data files a page fetches (`operator.json`, for the legal pages) in
  Chromium: the extension cannot hold them, and its own download of the
  file proves nothing about the bytes the page was given. In Firefox the
  page receives them only as signed
- Anything at all when the extension is not installed, is disabled, or has
  had its host permission revoked. In particular the redirect of an invite
  link cannot be prevented by the site itself. A page the extension still
  sees without standing access to the site (access on request) is never
  shown as verified or partially verified
- Compromised signing key. An attacker holding it can sign a manifest for
  scripts of its own. Since extension 1.8.0 the manifest is read from the
  main branch, so that a release of the site needs no new extension; with
  write access to the repository as well, such a manifest reaches users
  without any extension passing store review. Up to 1.7.0 the manifest of a
  release tag was read, and new code reached users only with a new
  extension. The key is kept offline for that reason
- A server that keeps serving an older signed release to a browser whose
  extension cannot reach GitHub: with no newer manifest the old one still
  matches. Once the extension has seen a newer manifest it refuses older
  ones (sequence), and as long as it can reach GitHub it learns of every
  new release
- Malicious browser extension updates, and other extensions: an extension
  with access to the site can read and change everything. Changes to the
  page whose origin cannot be attested are listed, never judged
- Abuse of a bug in already signed client code
- Dynamic content manipulation (API responses)

#### Defense in Depth

| Layer | Protection | Bypassed by |
|-------|------------|-------------|
| Hash-only CSP from the signed manifest | Blocks arbitrary injected scripts before execution | Signed trusted-code gadget/bug; extension not installed |
| Browser SRI | Blocks modified bytes for allowlisted external scripts | SRI removed without the CSP |
| Extension SRI check | Detects missing/wrong integrity | User ignoring warnings |
| Extension hash verification | Detects file tampering (all manifest files) | User ignoring warnings |
| Manifest signature | Authenticates hash list | Key compromise |
| Out-of-band manifest | Server can't forge hashes, nor hide a newer release | Signing key and GitHub write access together |
| **Anti-downgrade sequence** | Prevents replay of old manifests | Storage cleared + old manifest |

#### Failure Modes

| Condition | State | What the user sees |
|-----------|-------|--------------------|
| Page bytes match the signed hash, policy in force (Firefox) | Verified | Green badge |
| Policy in force, page not attestable (Chromium) | Partially verified | Yellow check badge; the popup says a complete check is currently possible only in Firefox |
| Page bytes differ from the signed hash (Firefox) | Failed | Block page, red overlay without dismiss |
| A file served to the extension differs from its signed hash | Failed | Red overlay without dismiss |
| Unsigned stylesheet from the site loaded, in the page or in a shadow tree | Failed | Red overlay without dismiss |
| Script policy not in force, another policy reported in its place (not in Chromium, which reports no violation an extension causes), or service worker controls the page | Failed | Document stopped, red overlay |
| Shadow tree present while the page was parsed (Chromium) | Unverifiable | Amber bar |
| Extension without standing access to the site, where its content script still runs | Unverifiable | Amber bar |
| Data file given to the page differs from its signed hash (Firefox) | Failed | File withheld, red overlay without dismiss |
| `<meta http-equiv="refresh">` in the page | Notice | Document stopped, amber bar |
| Manifest signature invalid or sequence too low | Failed | Red overlay without dismiss |
| Redirect of a document off the site | Failed | Navigation blocked |
| Policy violation attributed to the page | Notice | Amber bar, dismissible |
| Manifest unavailable and nothing stored | Unverifiable | Amber bar (Chromium), block page (Firefox) |
| Page did not pass through the response filter (Firefox) | Unverifiable | Amber overlay with reload |
| Inline script element, other extension's resource, or shadow tree attached after parsing | unchanged | Listed in the popup only |
| File hash differs from its SRI attribute | n/a | Browser blocks the file |

#### Limitations

1. **First-Use Trust**: User must trust the initial extension installation
2. **Update Window**: Between file changes and hash list update, verification fails
3. **Key Compromise**: If signing key is compromised, protection is void
4. **Chromium**: the page HTML cannot be attested, see above
5. **Extension Required**: Without the extension none of this applies
6. **Firefox filter gaps**: the response filter does not attach to
   navigations started from some internal pages (`about:preferences`) and to
   documents answered by a service worker. Both are handled by cancelling
   the response; the service worker case is covered by a browser test, the
   internal-page case only by a check in code

#### Recommendations

For maximum security:
1. Install extensions from source code review, not pre-built packages
2. Verify the embedded public key matches the project's published key
3. Prefer Firefox when the server must not be trusted with the page itself
4. Report any unexpected verification failures

---

## Responsible Disclosure

### Reporting Security Vulnerabilities

If you discover a security vulnerability in PinChat, please report it responsibly:

1. **Do NOT** disclose the vulnerability publicly before it is fixed
2. **Do NOT** exploit the vulnerability beyond what is necessary to demonstrate it
3. **Do** provide sufficient detail for us to reproduce and fix the issue

### Contact

Report vulnerabilities via:
- GitHub Security Advisories (preferred)
- Email: security@pinchat.im

### What to Include

- Description of the vulnerability
- Steps to reproduce
- Potential impact assessment
- Suggested remediation (if any)

### Response Timeline

| Phase | Timeline |
|-------|----------|
| Initial Response | 48 hours |
| Vulnerability Confirmation | 7 days |
| Fix Development | Varies by severity |
| Public Disclosure | After fix deployed + 30 days |

### Severity Classification

| Severity | Criteria | Example |
|----------|----------|---------|
| Critical | Remote code execution, key compromise | Server-side key extraction |
| High | Authentication bypass, data exposure | Session hijacking |
| Medium | Limited data exposure, DoS | Rate limit bypass |
| Low | Information disclosure, minor issues | Verbose error messages |

### Recognition

Security researchers who responsibly disclose valid vulnerabilities will be:
- Credited in release notes (if desired)
- Listed in security acknowledgments

---

## Cryptographic Audit Status

**Current Status**: Not formally audited

This implementation follows established protocols (Signal Double Ratchet) and uses standard cryptographic primitives via the WebCrypto API. However, it has not undergone a formal security audit by an independent third party.

**Security Features Implemented**:
- ✅ Subresource Integrity (SRI) for all static assets
- ✅ Browser extension with SRI verification
- ✅ Signed manifest hosted out-of-band (GitHub)
- ✅ CSP preventing inline script execution

**Recommendations before production use**:
1. Commission a professional cryptographic audit
2. Consider certificate pinning for mobile clients
3. Establish incident response procedures
4. Set up monitoring for manifest signature failures
