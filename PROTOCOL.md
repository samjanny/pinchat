# Protocol Specification

This document specifies the PinChat messaging protocol, including message formats, handshake procedures, and cryptographic operations.

**Protocol version: 1** (first explicitly numbered version, introduced in v0.2.0). Pre-release clients that emit headers without a `v` field, or that attempt the WebSocket upgrade with a JWT in the query string, are considered "v0 implicit" and will be rejected.

## Table of Contents

1. [Protocol Overview](#protocol-overview)
2. [Session Establishment](#session-establishment)
3. [Key Exchange Protocol](#key-exchange-protocol)
4. [Double Ratchet Implementation](#double-ratchet-implementation)
5. [Message Formats](#message-formats)
6. [WebSocket Protocol](#websocket-protocol)
7. [Error Handling](#error-handling)

---

## Protocol Overview

### Protocol Stack

```
+--------------------------------------------------+
|              Application Layer                    |
|         (Messages, Images, Commands)              |
+--------------------------------------------------+
|              Double Ratchet Layer                 |
|         (PFS, PCS, Chain Management)              |
+--------------------------------------------------+
|              Cryptographic Layer                  |
|         (AES-GCM, ECDH, ECDSA, HKDF)             |
+--------------------------------------------------+
|              Transport Layer                      |
|         (WebSocket over TLS 1.2 or 1.3)           |
+--------------------------------------------------+
```

### Protocol Phases

1. **Room Creation**: Server allocates room ID, client generates bootstrap key
2. **Connection**: Client connects via WebSocket with JWT authentication
3. **Key Exchange**: ECDH handshake with identity authentication
4. **Double Ratchet Initialization**: Both parties establish symmetric chains
5. **Messaging**: Encrypted message exchange with automatic ratcheting
6. **Cleanup**: Room expiration and key destruction

---

## Session Establishment

### Room Creation

```
Client                                    Server
   |                                         |
   |-------- POST /api/rooms --------------->|
   |         {type, ttl, max_participants}   |
   |                                         |
   |<------- 201 Created --------------------|
   |         {room_id}                       |
   |                                         |
```

**Request Format**:
```json
{
  "room_type": "one_to_one" | "group",
  "ttl": 60,
  "max_participants": 2
}
```

**Response Format**:
```json
{
  "room_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

### Bootstrap Key Generation

The Bootstrap Key is a 256-bit AES key that enables the initial encrypted key exchange between participants.

**Generation**:
```javascript
// Client-side generation using WebCrypto CSPRNG
bootstrapKey = crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,  // extractable for URL encoding
    ['encrypt', 'decrypt']
);
```

**URL Distribution**:
```
https://host/c/{room_id}#key={base64url_encoded_key}
```

**Why URL Fragment?**

Per RFC 3986, the URL fragment (everything after `#`) is processed client-side only and never sent to the server in HTTP requests. This ensures:

1. Server cannot intercept the Bootstrap Key
2. Server logs do not contain key material
3. Key distribution is inherently out-of-band

**Post-load lifecycle.** After the first successful import, the client
(`crypto.js#extractKeyFromURL`) moves the fragment bytes into tab-scoped
`sessionStorage` under the key `pinchat_hash:${pathname}?room=${room_id}`
and clears `window.location.hash` via `history.replaceState`. The key remains
recoverable for reload and reconnect of the same room within the tab; a page
for another room never reads it. It is no longer
visible in the URL bar, browser history, or to any other same-origin
code reading `window.location.hash`. The CryptoKey reference itself is
dropped via `deleteBootstrapKey()` once the Double Ratchet takes over.

If the user is unauthenticated and bounces through `/login`, a small
head-loaded script (`login-stash.js`) detects the fragment, stashes it
in `sessionStorage` keyed for the eventual `/static/chat.html?room=<room_id>`
landing page of the room named in the redirect, and scrubs the URL bar before
the login form renders. This means
the bootstrap secret never lingers on `/login` either.

**Security Note**: The Bootstrap Key must be shared through a secure channel (encrypted messaging, voice call, in-person). If an attacker obtains both the room URL and the Bootstrap Key, they can join the room and participate in the encrypted conversation.

### WebSocket Connection (v1)

JWT is carried in the `Sec-WebSocket-Protocol` header, NOT in the URL query
string. The token therefore never appears in proxy/referrer/middlebox logs.

```
Client                                    Server
   |                                         |
   |-------- POST /api/ws-token/{room} ----->|
   |         Cookie: session=...             |
   |         X-CSRF-Token: ...               |
   |         X-Pow-Nonce: ...                |
   |                                         |
   |<------- 200 OK -------------------------|
   |         {token, connection_id,          |
   |          protocol_version: 1,           |
   |          supported_subprotocols:        |
   |            ["pinchat.v1"]}              |
   |                                         |
   |   [Client gates: protocol_version == 1  |
   |    and "pinchat.v1" in supported list,  |
   |    else fatal PROTOCOL_OR_AUTH_FAILURE] |
   |                                         |
   |-------- WS /ws/{room} ----------------->|
   |   Sec-WebSocket-Protocol:               |
   |     pinchat.v1, pinchat.v1.jwt.<jwt>    |
   |                                         |
   |<------- 101 Switching Protocols --------|
   |         Sec-WebSocket-Protocol:         |
   |           pinchat.v1                    |
   |         (token NOT echoed)              |
   |                                         |
```

**Server rejection paths** (pre-upgrade, before `on_upgrade`), in this order:
- No `Sec-WebSocket-Protocol` header -> **401 Unauthorized**
- No `pinchat.v1` base offered -> **426 Upgrade Required**
- No `pinchat.v1.jwt.<token>` companion -> **401 Unauthorized**
- `Origin` not in `CORS_ALLOWED_ORIGINS`, or missing outside development
  mode -> **403**
- Invalid / expired JWT -> **401**; wrong room_id -> **403**; a creator
  bootstrap token of a generation already revoked -> **403**
- The relay, or the client's address, at its connection limit -> **503**
  or **429**, with `Retry-After: 30`
- Room missing, expired, or full for an identity that holds no slot in it
  -> **404** (one answer for the three)
- The token's identity still has an open socket -> **409 Conflict**; the
  relay then probes that socket (see "Tokens and Reconnects")
- Replayed jti -> **403**

Every rejection but the last leaves the single-use token unspent: the client
may present it again while it is valid. A browser sees any of them only as a
failed connection (close code 1006). After the upgrade, admission can still
refuse the socket (a concurrent resume of the same identity won, or its
reservation ended in between): the relay then sends an `error` frame and
closes with 1008.

### Room Creation Response (v1)

`POST /api/rooms` includes the protocol metadata alongside the creator's
optional `ws_token` so the creator-optimization path can gate identically:

```json
{
  "room_id": "...",
  "room_type": "...",
  "ttl_minutes": 60,
  "max_participants": 2,
  "ws_token": "...",
  "connection_id": "...",
  "creator_bootstrap_token": "...",
  "protocol_version": 1,
  "supported_subprotocols": ["pinchat.v1"]
}
```

`creator_bootstrap_token` is present only for group rooms. It is a
tab-scoped relay capability, separate from the MLS invitation secrets, used
only to re-mint the same preallocated creator `connection_id` if the initial
short-lived WebSocket JWT expires or the transport fails before `Connected`.
The server retains only its SHA-256 digest, reserves the creator's participant
slot, refuses non-creator admission until the creator has established the
first ordered-control boundary, and permanently revokes the capability when
the creator first ACKs an ordered MLS control. Subsequent reconnects use the
longer-lived resume token delivered inside the direct `Connected` frame.

The experimental group-room creation endpoint is disabled unless the server
operator explicitly sets `GROUP_CHAT_ENABLED=true`. This is a deployment
feature gate only; it does not alter MLS wire formats, transcript hashes, or
key-schedule derivations.

---

## Key Exchange Protocol

### Handshake Message Structure (v3)

The wire message carries only routing/context fields; all key material and the
identity signature are inside the AES-GCM envelope encrypted under the bootstrap
key (from the URL fragment), so the handshake frame itself does not show the
identity public key to the relay.

This does not hide the identity key from the relay. Every message header
carries `sig`, an ECDSA signature over cleartext fields (see "DH Header
Signature"), and ECDSA public-key recovery turns any two headers into the
sender's identity public key. Within one room the relay can therefore learn
each participant's identity key and recognise that participant across
reconnects and new handshakes. What prevents it from linking rooms is that the
client generates and stores a separate identity keypair per room (one IndexedDB
entry per room, 24 h at most): the key recovered in one room says nothing about
the key used in another. Transport metadata such as IP addresses, the login
session cookie, timing and connection data is not hidden either.

```
ecdh_public_key payload (JSON)
+--------------------------------------------------+
| Field               | Size      | Description    |
+--------------------------------------------------+
| version             | JSON int  | 3 (fail-closed |
|                     |           |  on non-v3)    |
+--------------------------------------------------+
| encryptedEnvelope   | Variable  | AES-GCM(boot,  |
|                     | (base64)  |  envelope,AAD) |
+--------------------------------------------------+
| timestamp           | JSON int  | Unix ms epoch  |
+--------------------------------------------------+
| nonce               | Variable  | Base64url of a |
|                     | (base64)  | 16-byte nonce  |
+--------------------------------------------------+

Envelope plaintext (inside AES-GCM), length-prefixed (u16-be):
  u8(version=3)
  || lp(handshakePublicKey)   97B  - P-384, derives S, then DESTROYED
  || lp(ratchetPublicKey)     97B  - P-384, becomes Double Ratchet DHs
  || lp(identityPublicKey)    97B  - ECDSA P-384, per room, encrypted here
  || lp(signature)            96B  - P1363 ECDSA P-384 / SHA-384 over
                                     the transcript below

AAD (unchanged): roomId || senderId || timestamp || nonce  (TLV)

Signed transcript (identity key signs this):
  "pinchat-handshake-v3"
    || lp(roomId) || lp(senderId) || lp(timestampAscii) || lp(nonce)
    || lp(handshakePublicKey) || lp(ratchetPublicKey)
```

PFS key separation: the private key that derives the initial shared secret S
(handshakeKeyPair) is NEVER handed to the Double Ratchet and is destroyed after
the handshake. The ratchet retains only ratchetKeyPair, whose private side does
not reconstruct S. This closes the "initial secret recomputable after cleanup"
gap: `extractable:false` prevented key exfiltration but not its use as an ECDH
oracle, so under a later client compromise a retained S-deriving key would still
have let an attacker rebuild the initial chain keys and decrypt captured
initial-chain messages.

Versions of the envelope. v2 introduced the two keypairs above, on P-256
(65-byte keys, 64-byte signature, ECDSA with SHA-256, transcript tag
`pinchat-handshake-v2`). v3 is the same layout on P-384: 97-byte keys, a
96-byte signature, ECDSA with SHA-384, the shared secret S is the 48-byte
x-coordinate, and the transcript tag is `pinchat-handshake-v3`. A v3 client
refuses every other version by number, and refuses an envelope that claims
v3 but carries keys or a signature of another width. There is no
negotiation and no fallback to P-256.

Note: these are versions of the E2E handshake envelope only. The WebSocket
frame subprotocol (`pinchat.v1`) and `PINCHAT_PROTOCOL_VERSION` are
unchanged - the relay is a blind forwarder of the opaque payload and
performs no server-side crypto. The relay bounds the two header fields of a
1:1 message at 140 characters each, which fits the 130 characters of a
P-384 `dh` and the 128 of a `sig`.

### Handshake Protocol Flow

The handshake is symmetric: as soon as a 1:1 room reaches two
participants, BOTH clients build and send a single `ecdh_public_key`
frame. There is no init/response pairing on the wire; each side
processes the peer's frame independently.

```
  Alice                     Server (blind relay)                  Bob
    |                              |                               |
    |  1. Load or generate this room's Identity Keypair            |
    |     (ECDSA, one per room, persisted, 24h TTL)                |
    |  2. Generate handshake + ratchet ECDH keypairs               |
    |  3. Sign transcript binding both public keys + context       |
    |  4. Encrypt keys + identity + signature with Bootstrap Key   |
    |     and AAD (room, sender, timestamp, nonce)                  |
    |                              |                               |
    |------ ecdh_public_key ------>|------ ecdh_public_key ------->|
    |<----- ecdh_public_key -------|<----- ecdh_public_key --------|
    |                              |                               |
    |  5. Decrypt envelope and validate AAD/schema                 |
    |  6. Verify signature and import all keys into temporaries    |
    |  7. Atomically commit peer identity, keys, and context       |
    |  8. Derive S = ECDH(own_handshake_priv, peer_handshake_pub)  |
    |  9. Determine role: the lexicographically smaller            |
    |     connection ID becomes Initiator                          |
    | 10. Initialize Double Ratchet with ratchetKeyPair as DHs     |
    |     initialMaterial = HKDF(S, "DoubleRatchet-Init-v1", 96B)  |
```

Steps 1-4 run on both sides (the diagram shows one copy). All parsing,
signature verification, and P-384 point imports complete before step 7; a
malformed or signed off-curve point therefore leaves peer state unchanged.
Role determination requires no extra round trip: both clients compare the
two server-assigned connection IDs as strings, and the smaller one
takes the Initiator chain labels (see Double Ratchet Initialization).

### AAD Structure for Handshake

TLV (Type-Length-Value) encoding prevents parsing ambiguity:

```
AAD = TLV([
    {type: 0x01, value: room_id},      // ROOM_ID
    {type: 0x02, value: sender_id},    // SENDER_ID
    {type: 0x03, value: timestamp},    // TIMESTAMP (8 bytes)
    {type: 0x04, value: nonce}         // NONCE (16 bytes)
])

TLV Format: [type:1 byte][length:2 bytes BE][value:n bytes]
```

### Timestamp Validation

- Maximum age: 60 seconds
- Future tolerance: 30 seconds (clock skew)

---

## Double Ratchet Implementation

### Initialization

```
Input: sharedSecret (48 bytes, the x-coordinate of the P-384 handshake
       ECDH), isInitiator (boolean)

1. initialMaterial = HKDF(sharedSecret, zeros(32),
                          "DoubleRatchet-Init-v1", 96)
   rootKey = initialMaterial[0..32]

2. If isInitiator:
     sendingChainKey   = initialMaterial[32..64]
     receivingChainKey = initialMaterial[64..96]
   Else:
     sendingChainKey   = initialMaterial[64..96]
     receivingChainKey = initialMaterial[32..64]

3. Initialize sending chain with sendingChainKey
4. Initialize receiving chain with receivingChainKey
5. Clear the caller's sharedSecret buffer after SAS generation
```

### DH Ratchet (Receive-Side)

Triggered when receiving a message with a new DH public key, after its
header signature has verified:

```
HKDF(ikm, salt, info, L) = HKDF-SHA256 with input key material ikm,
                           salt salt, info info, L output bytes

1. Store the skipped keys of the current receiving chain up to pn
   (bounded by MAX_SKIP), then save the previous chain state:
   PN = Ns (previous chain length)
   Ns = 0
   Nr = 0

2. Update peer public key:
   DHr = new_public_key

3. Derive receiving chain (one 64-byte HKDF output, split in two):
   DH_out = ECDH(DHs.private, DHr)
   out    = HKDF(rootKey, DH_out, "DoubleRatchet-RootKey", 64)
   rootKey'          = out[0..32]
   receivingChainKey = out[32..64]

4. Generate new keypair:
   DHs = new ECDH keypair

5. Derive sending chain:
   DH_out' = ECDH(DHs.private, DHr)
   out'    = HKDF(rootKey', DH_out', "DoubleRatchet-RootKey", 64)
   rootKey''       = out'[0..32]
   sendingChainKey = out'[32..64]

6. Update root key:
   rootKey.fill(0); rootKey = rootKey''
   ratchetCount++
   drop skipped keys more than one ratchet round old
   sign the new DHs (see DH Header Signature)
```

The root key is the HKDF input key material and the DH output is the salt.
Chain keys come from the same HKDF output as the next root key, never from a
second expansion of the retained root key, so the root key kept after a step
does not reconstruct the chain keys it produced. Releases before v0.5.0 derived
each chain key as `HKDF(rootKey', zeros(32), "ChainKey", 32)` from the root
key they kept; that derivation is gone.

### DH Ratchet (Send-Side)

Triggered before sending when a peer DH key is known (`DHr` set) and
`hasRatchetedSinceReceive == false`:

```
1. Save previous chain state:
   PN = Ns
   Ns = 0

2. Generate new keypair:
   DHs = new ECDH keypair

3. Derive new sending chain:
   DH_out = ECDH(DHs.private, DHr)
   out    = HKDF(rootKey, DH_out, "DoubleRatchet-RootKey", 64)
   rootKey'        = out[0..32]
   sendingChainKey = out[32..64]

4. Update root key:
   rootKey.fill(0); rootKey = rootKey'
   ratchetCount++
   hasRatchetedSinceReceive = true
   sign the new DHs
```

### Symmetric Ratchet (Chain Ratchet)

```
// Derive message key
messageKey = HMAC-SHA256(chainKey, "MessageKey-" || counter)

// Advance chain
chainKey' = HMAC-SHA256(chainKey, "ChainRatchet")

// Replace the old chain key (the reference is dropped; the old buffer is
// not overwritten, see SECURITY.md "JS Memory Zeroization is Best-Effort")
chainKey = chainKey'
```

### Skipped-Key Store (Out-of-Order Tolerance)

Out-of-order delivery is handled entirely by the Double Ratchet's
skipped-key store; the ChainRatchet itself derives keys strictly from
its current position. (Earlier revisions documented a 16-entry sliding
window of pre-derived keys inside the ChainRatchet; that mechanism was
vestigial and has been removed.)

- `skipMessageKeys(until)` is invoked when `messageNumber > Nr` (forward
  jump within the current chain) and on receive-side DH ratchet when
  `prevChainLength > Nr` (carry across chain rotation). Skipped keys
  are indexed by `${dh_public_key_base64}:${n}` and bounded globally by
  `MAX_SKIPPED_KEYS_TOTAL = 1000` with FIFO eviction. The receive path
  short-circuits on a `skippedKeys` hit before any ratchet branch fires,
  so a late message from a previous DH chain decrypts via its stored
  key without triggering a spurious DH ratchet.
- Per-chain forward jumps are capped at `MAX_SKIP = 100` (DoS bound).
- Skipped keys are single-use (deleted after successful AEAD), and keys
  from chains more than one ratchet round old are pruned on every DH
  ratchet (PFS).

---

## Message Formats

### Encrypted Message Structure

```
Message Envelope (JSON)
{
  "type": "message",
  "payload": "<base64url>",
  "header": {
    "v": 1,                  // Protocol version (required)
    "dh": "<base64url>",     // Current DH public key
    "pn": 0,                 // Previous chain length
    "n": 5,                  // Message number
    "rc": 2,                 // Ratchet count
    "sig": "<base64url>"     // ECDSA signature (see below)
  }
}
```

**`header` is mandatory** for `message` and `image` types in v1. Server rejects any envelope with missing, malformed, or `v != 1` header.

### DH Header Signature (v3)

To defeat live MITM on the Double Ratchet rotations, every outgoing header carries an ECDSA P-384 signature with SHA-384 (`sig`, 96 bytes, P1363) over the canonical byte sequence:

```
canonical = "pinchat-drheader-v3"
         || len(dh_raw):u16_be || dh_raw
         || pn:u32_be || n:u32_be || rc:u32_be
```

The domain tag is the hardcoded literal `pinchat-drheader-v3` (`-v2` while the keys were P-256, up to v0.9.4). It is NOT derived from `header.v`, which stays `1`: the wire-protocol version and the signature domain tag are independent identifiers. `v` gates the envelope shape; the tag provides domain separation for the signature input.

Every semantic counter carried in the header is inside the signed tuple, so an active relay cannot flip `pn`, `n`, or `rc` in transit without invalidating the signature. Binding to `rc` means a signature is valid only for its ratchet round; binding to `n` means it is valid only for the single message that carries it, so a signature cannot be lifted onto a different message of the same chain.

Because `n` changes on every message, the signature is recomputed per send rather than cached per DH keypair: `encryptMessage` calls `signCurrentDHs(PN, messageNumber)` immediately after reserving the message number and before emitting the header. The calls in `initialize`, `performDHRatchetOnReceive` and `performSendSideDHRatchet` only prime `DHsSignature` so the field is never null between a keypair rotation and the next send.

On receive: verify before touching chain state. On failure, throw `SIGNATURE_INVALID`, tear down identity, close WebSocket with 1008 Policy Violation, suppress auto-reconnect (user must refresh).

**Not covered by the canonical:** `room_id` and the sorted identity public key pair. The signature proves "the identity-key holder produced this DH public key at this ratchet round and message number", not "within this session". See F-03 in the Backlog for the residual gap and why the v2 tag alone did not close it.

### Payload Structure

```
Payload = IV || Ciphertext || AuthTag

IV:        12 bytes (96 bits)
Ciphertext: Variable length
AuthTag:   16 bytes (128 bits)
```

### Plaintext Envelope (Pre-Encryption)

```json
{
  "ts": 1700000000000,
  "text": "Hello, world!"
}
```

### AAD for Message Encryption

```
AAD = TLV([
    {type: 0x01, value: room_id},           // ROOM_ID
    {type: 0x02, value: sender_id},         // SENDER_ID
    {type: 0x05, value: message_number},    // MESSAGE_NUMBER (8 bytes)
    {type: 0x06, value: msg_type},          // MESSAGE_TYPE ("message" | "image")
    {type: 0x07, value: ratchet_count},     // RATCHET_COUNT (8 bytes)
    {type: 0x08, value: prev_chain_length}  // PREVIOUS_CHAIN_LENGTH (8 bytes)
])
```

Field order is part of the wire format: the TLV sequence is emitted in exactly the order above, with `PREVIOUS_CHAIN_LENGTH` (0x08) appended last. Image messages use the identical field set with `MESSAGE_TYPE = "image"`; there is no separate image AAD.

`pn` entered the AAD with the F-06 fix (see Backlog). Before that an active relay could flip `pn` in transit, the AEAD tag would still verify, and the receiver would burn up to `MAX_SKIP = 100` skipped-key derivations before rejecting.

### Image Message Structure

```json
{
  "type": "image",
  "payload": "<base64url>",
  "header": {
    "v": 1,
    "dh": "<base64url>",
    "pn": 0,
    "n": 6,
    "rc": 2,
    "sig": "<base64url>"
  }
}
```

The header carries the same mandatory `v` and `sig` fields as text
messages; the server rejects an image envelope without them.

### Image Plaintext Envelope

```json
{
  "type": "image",
  "mimeType": "image/jpeg",
  "data": "<base64>",
  "ts": 1700000000000
}
```

---

## WebSocket Protocol

What follows is the relay as implemented in `src/handlers/websocket.rs` and
the browser client of `static/js/websocket.js` and `static/js/app.js`. Every
frame is a JSON text frame. Binary frames are counted against the frame rate
limit and dropped. The relay checks the shape of what it relays, never its
cryptographic content, and it takes `sender_id` from the signed upgrade
token, never from the frame.

### Tokens and Reconnects

`POST /api/ws-token/{room_id}` (session cookie, `X-CSRF-Token`, a proof of
work in `X-Pow-Nonce`) returns a single-use upgrade token, valid for
`JWT_TOKEN_TTL_SECS` (30 seconds), for a newly allocated `connection_id`.
Three optional request headers change that:

| Header | Meaning |
|--------|---------|
| `X-PinChat-Resume-Token` | The `resume_token` of a `connected` frame: the token is minted for that same `connection_id`, marked as a resume |
| `X-PinChat-MLS-Control-Seq` | Group rooms, required with the resume credential: the highest control sequence the browser has applied, bound into the token |
| `X-PinChat-Creator-Bootstrap` | The `creator_bootstrap_token` of a group room, until the creator's first `mlsack`: the token is minted for the creator's preallocated `connection_id` |

The first two are refused together with the third (400). Refusals specific
to reconnects are `409` with a JSON `code`:

| `code` | When | Client |
|--------|------|--------|
| `RESUME_REJECTED` | The credential is invalid or expired, or the identity's reconnect grace period is over | One-to-one: continues as a new participant, with a new handshake. Group: stops; the tab has to join again |
| `MLS_CONTROL_RESYNC_REQUIRED` | Group: the cursor is missing, or no longer in the log | Stops: it cannot catch up safely |
| `CREATOR_BOOTSTRAP_REJECTED` | The bootstrap capability is invalid, used up, or names a one-to-one room | Stops |

A relay or an address at its connection limit is answered before the proof
of work, with 503 (`RELAY_FULL`) or 429 (`ADDRESS_FULL`) and
`Retry-After: 30`; a missing, expired or full room with 404.

A participant whose socket goes away keeps its place in the room for
`WS_RECONNECT_GRACE_SECS` (20 seconds). A resume within that time reclaims
the same `connection_id`: the room sees no `userleft` and no `userjoined`, a
one-to-one session keeps its Double Ratchet and its SAS decision, and a group
member keeps its MLS leaf. The departure is announced only when the grace
period has passed without a resume. Each disconnect has its own grace
period: one that the participant resumed from ends nothing later.

The resume credential is a bearer token. It is sent only in the
participant's own `connected` frame, is valid for the room's TTL from that
admission, and is kept in page memory only. While the relay still holds an
earlier socket of the identity, for instance after a change of network, an
upgrade with a resume token is refused with 409 and its token is not spent.
The old socket is not taken over; it is probed. The first such refusal
sends it a Ping and gives it 5 seconds to send anything at all, a pong or
part of a message. A socket that sends nothing is closed then, exactly as
at its idle timeout (1001); its identity detaches and its grace period
starts, so a resume from then on succeeds, with the same token if it is
still valid. A socket that answers stays, and the upgrade keeps being
refused. While a probe is pending, further refusals neither extend nor
repeat it. A socket still replaying its backlog is not probed.

### Client Messages

| `type` | Room | Fields | Relay |
|--------|------|--------|-------|
| `ecdh_public_key` | one-to-one | `payload`, at most 8192 characters | Relayed with `sender_id`. At most `ECDH_BURST_LIMIT` (8) per `ECDH_BURST_WINDOW_SECS` (60 s), then closed with 1008 |
| `message` | one-to-one | `payload`, at most 64 KiB; `header` with `v` = 1 and `dh`, `sig` of at most 140 characters | Relayed with `sender_id` |
| `image` | one-to-one | `payload`, at most the encoded size of a `MAX_IMAGE_SIZE` picture; `header` | Relayed with `sender_id` |
| `mls` | group | `payload` (canonical Base64url), `wire_format`, and per format `ratchet_tree`, `key_package_ref`, `commit_ref`, `bootstrap_proof` | See "Group Rooms" |
| `mlsack` | group | `control_seq` and nothing else | Recorded, never relayed |

Every frame counts against `FRAME_RATE_LIMIT` (120 per
`MSG_RATE_WINDOW_SECS`), every `message`, `image` and `mls` against
`MSG_RATE_LIMIT` (30); beyond either the connection is closed with 1008. A
type that is not valid for the room, an unknown type, malformed JSON, a
malformed header or MLS envelope and an ACK of a sequence the relay has not
sent count as protocol errors; at `PROTOCOL_ERROR_LIMIT` (10) the
connection is closed with 1008. A `message` or `image` above its size limit
is not relayed and its sender gets an `error`.

A frame identical to one already relayed in the room, payload and metadata
alike, is dropped without an answer. The browsers do not depend on this:
their own replay protection is authoritative.

Messages, pictures and group envelopes also count against the room's
traffic limit: `ROOM_MSG_RATE_LIMIT` (120) frames and `ROOM_BYTE_RATE_LIMIT`
(8 MiB) bytes per `MSG_RATE_WINDOW_SECS`, of which one sender may take half
while another participant is present. A `message`, an `image` or an MLS
PrivateMessage beyond it is not relayed, and its sender gets an `error`
saying so; a group control beyond it is handled as described under
"Group Rooms".

A frame accepted for relaying that finds the relay's broadcast budgets full
waits up to 30 seconds for room, and the connection reads nothing else
meanwhile. After that its connection is closed with 1013; an
`ecdh_public_key` frame is dropped instead.

### Relay Messages

| `type` | Fields | Sent |
|--------|--------|------|
| `connected` | `user_id`, `room_id`, `participant_count`, `room_type`, `ttl_minutes`, `max_participants`, `max_image_size`, `created_at`, `resume_token`, `resumed`, and for a group `mls_control_cursor` | To the socket alone, first, once it is admitted |
| `userjoined` | `user_id`, `participant_count`, and for a group `control_seq` | To the room, when a participant is admitted for the first time |
| `userleft` | `user_id`, `participant_count`, and for a group `control_seq` | To the room, when a participant's grace period ends or it is evicted |
| `ecdh_public_key`, `message`, `image` | As sent, with `sender_id` | To the room |
| `mls` | As sent, with `sender_id` and, for a control, `control_seq` | To the room |
| `mlssync` | `through_seq` | To a group socket alone, when its replay is complete |
| `mlsrejected` | `commit_ref`, `reason`, `retry_after_secs` | To the sender alone, when a group control is refused |
| `error` | `message` | To the socket alone: text for the user, not a code |

What is relayed to the room goes to every socket of the room, the sender's
included. Browsers ignore frames that carry their own `sender_id`, except
the echo of their own pending Commit, which is how the relay tells them it
accepted it. In a one-to-one room the `userjoined` of a participant is sent
before its socket subscribes, so it does not get its own; in a group the
participant receives its own `userjoined`, in sequence.

The relay never refuses its own `userjoined` and `userleft` for lack of room
in its budgets: a peer starts or ends its handshake on them, and a group's
membership depends on them.

### Group Rooms

An `mls` envelope has a `wire_format` of RFC 9420:

| `wire_format` | Content | Fields | Decoded size |
|---------------|---------|--------|--------------|
| 1 | PublicMessage: a Proposal or a Commit, told apart from the framing | A Commit needs `commit_ref`, the Base64url SHA-256 of its payload, and an Add Commit also `key_package_ref`; a Proposal carries neither | 128 KiB |
| 2 | PrivateMessage | None | `MAX_IMAGE_SIZE` + 64 KiB |
| 3 | Welcome | `key_package_ref`, `commit_ref` and `ratchet_tree` (at most 64 KiB) | 128 KiB |
| 5 | KeyPackage | `bootstrap_proof` | 16 KiB |

References and the proof are 43-character canonical Base64url SHA-256
values. A Commit counts against `COMMIT_RATE_LIMIT` (24 per
`COMMIT_RATE_WINDOW_SECS`, 60 s) and is answered with `mlsrejected` beyond
it; a Proposal against `PROPOSAL_RATE_LIMIT` (8 per 60 s), beyond which the
connection is closed with 1008.

**The control log.** Proposals, Commits, Welcomes and KeyPackages (the
controls) and the relay's `userjoined` and `userleft` share one sequence per
room, `control_seq`, from 1, and are kept in order in the room's log: 256
entries and 2 MiB, of which 32 entries and 128 KiB are kept for joins and
leaves. PrivateMessages have no sequence and are not kept: a member that is
not connected when one is sent never gets it.

- Only the group's creator may send a Commit or a Welcome. From anyone else
  it is answered with `mlsrejected` `not_group_creator` before it counts
  against the room's traffic limit, and counts as a protocol error.
- A KeyPackage needs a reference that is new to the room, and each
  participant may publish one per admission. An Add Commit names an accepted
  KeyPackage; the Welcome that follows it must carry the same `commit_ref`
  and `key_package_ref`. A group consumes at most 1024 KeyPackages.
- The group's ciphersuite is 0x0007
  (MLS_256_DHKEMP384_AES256GCM_SHA384_P384), the only one the client
  speaks. `key_package_ref` is the RFC 9420 KeyPackageRef, a RefHash with
  the ciphersuite hash: 48 bytes of SHA-384, 64 base64url characters. The
  relay computes it from the KeyPackage it relays and refuses a reference
  of another width. `commit_ref` (SHA-256 of the Commit) and
  `bootstrap_proof` (HMAC-SHA256 under the invite PSK) are PinChat
  transport values and stay 32 bytes, 43 characters. Up to v0.9.4 the
  ciphersuite was 0x0002 and all three were 32 bytes.
- The browser acknowledges every control once it has applied it, with an
  `mlsack` of the highest sequence applied. Entries acknowledged by every
  participant leave the log.
- A participant is evicted when a control has waited 60 seconds for its
  acknowledgement, when 64 have waited longer than 5 seconds, or when 192
  are waiting. Its departure is announced at once; an evicted creator
  closes the room.
- The creator must connect first: until its own `userjoined` is sequenced,
  the room is full to everyone else. When the creator's grace period ends,
  the room is closed.
- The browser keeps every control it sent until the relay echoes it with a
  sequence. It sends those it still holds again after each `mlssync`.

A KeyPackage, Proposal or Welcome beyond the room's traffic limit, or one
the log cannot take, gets no `mlsrejected`: the connection is closed with
1013, and the browser sends the control again once it is back. The room is
closed if its log cannot take a join or a leave.

**Connecting.** A group socket receives, in order:

1. `connected`, whose `mls_control_cursor` is the head of the log on a first
   admission (what came before is not replayed) and the cursor bound into
   the token on a resume.
2. On a resume, the controls after the cursor, in windows of 16. After each
   window the relay waits up to 60 seconds for an `mlsack` of the window's
   last sequence and accepts nothing else meanwhile. Any other frame, more
   than 64 frames, or no such acknowledgement evicts the participant and
   closes the socket with 1008. Controls sequenced during the replay follow
   in further windows. The socket receives no live frames until the replay
   is complete, so PrivateMessages sent meanwhile do not reach it.
3. `mlssync`, whose `through_seq` is the last sequence replayed, or the
   cursor if there was none. The browser checks it against its own cursor.
   Live frames follow.
4. On a first admission, its own `userjoined`.

`mlsrejected` reasons:

| `reason` | `retry_after_secs` | Meaning |
|----------|--------------------|---------|
| `commit_rate_limited` | `COMMIT_RATE_WINDOW_SECS` | The sender's Commit rate limit |
| `room_rate_limited` | `MSG_RATE_WINDOW_SECS` | A Commit beyond the room's traffic limit |
| `not_group_creator` | 0 | A Commit or Welcome from someone other than the creator |
| `unknown_key_package_ref` | 0 | An Add for a KeyPackage the relay does not hold, or in a group that has consumed its 1024 KeyPackages and can admit nobody more |
| `commit_correlation_conflict` | 0 | A Commit reference already paired with another KeyPackage; counts as a protocol error |
| `welcome_not_correlated` | 0 | A Welcome without its accepted Add Commit, for instance because the joiner has left |

A reason with `retry_after_secs` 0 is final: the browser abandons the
control.

### Closing Codes

| Code | When |
|------|------|
| 1001 | The room expired or was closed; the connection reached `MAX_WS_CONNECTION_AGE_SECS` (30 minutes); nothing arrived for 90 seconds, or within 5 seconds of a liveness probe |
| 1002, 1007, 1009 | The client broke RFC 6455; sent text that is not UTF-8; sent a frame or message above the size limit |
| 1008 | A rate or protocol-error limit; the participant was evicted, or its identity is no longer in the room; it fell more than 64 frames behind its room; a message took more than 90 seconds to arrive; the replay rules above; admission refused after the upgrade |
| 1011 | The relay could not set up the connection |
| 1013 | A frame or control waited 30 seconds for room in the broadcast budgets; a group control beyond the room's traffic limit or not taken by the log |

The relay answers a client's Close with the same code and gives the closing
handshake 5 seconds.

---

## Error Handling

### Error Codes

The relay reports errors in four ways, all described in "WebSocket
Protocol": HTTP status codes of the token endpoint and of the upgrade, with
a JSON `code` for `RESUME_REJECTED`, `MLS_CONTROL_RESYNC_REQUIRED`,
`CREATOR_BOOTSTRAP_REJECTED`, `RELAY_FULL` and `ADDRESS_FULL`; `error`
frames, whose `message` is text for the user; `mlsrejected` frames and their
`reason`; and close codes. Failures the client detects itself are not on the
wire: `SIGNATURE_INVALID` (see "DH Header Signature (v3)") closes the socket
with 1008 and stops reconnecting.

### Recovery Procedures

**Desync Recovery**:
```
If receivedCounter > expectedCounter + MAX_SKIP:
    Throw error (possible DoS)

If receivedCounter > expectedCounter:
    Fast-forward chain to receivedCounter
    Log warning (messages dropped)
```

**Reconnection** (see "Tokens and Reconnects"):
```
1. Wait 1, 2, 4, 8 then 16 seconds; after five attempts stop until
   the user reconnects (CONNECTION_EXHAUSTED)
2. Obtain a new upgrade token with the resume credential, and in a
   group room the MLS control cursor
3. Upgrade: the same relay identity is resumed
4. One-to-one: keep the Double Ratchet, no new handshake
   Group: replay from the cursor, continue after mlssync
5. On RESUME_REJECTED, a one-to-one client continues as a new
   participant with a new handshake; a group tab stops
```

---

## SAS Verification Protocol

### SAS Generation (v5, current)

```
1. IKM        = sorted(IK_A_raw || IK_B_raw)
                (identity public keys, lexicographically sorted)
2. BLOCK_x    = handshakePub_x || ratchetPub_x
                (both live ECDH ephemeral keys of side x)
3. transcript = SHA-256( sorted(BLOCK_A, BLOCK_B) )
4. salt       = roomId || "pinchat-sas-v5"
5. info       = "SAS-display-v5" || transcript
6. sas        = HKDF-SHA256(IKM, salt, info, 96 bits)
7. Encode as 16 emoji (64-emoji alphabet, 6 bits each)
   Also display as 24 hex characters (12 dash-separated byte pairs)
```

Since v4 (handshake key separation) the transcript folds in BOTH ephemeral
public keys per side, so the out-of-band code authenticates the full
handshake - substituting or corrupting either the handshake key or the
ratchet key changes the SAS. v5 is the v4 derivation over the P-384 keys of
handshake v3 (194 bytes of identity keys, 97-byte ephemeral keys) under new
labels. Each version is wire-incompatible with the one before; both endpoints
must run the same one (a mismatch surfaces as a non-matching SAS, the correct
fail-closed behaviour).

The transcript binding makes the SAS authenticate the live session (the
ephemeral keys that derive the root key), not merely the identity pair,
and prevents offline precomputation by a malicious relay (audit H1; see
SECURITY.md for the full rationale). Because the ephemerals are fresh
per handshake, the displayed code changes on every reconnect: the
"verify once" UX is carried by identity-key persistence plus a verdict the
client binds to the verified peer identity key bytes, not by SAS stability.
A later handshake comes up verified only if the peer presents the same
identity key; any other key requires a fresh verification that cannot be
skipped.

Historical: v1 (pre-v0.3.0) used PBKDF2 with per-handshake nonces and
timestamps in the salt, 48-bit output, 8 emoji. v2 (v0.3.x) switched to
HKDF over the identity keys and roomId only, 72-bit output, 12 emoji.
Both are wire-incompatible with v3 at the display level; a version
mismatch surfaces as non-matching codes (fail closed).

### Verification Flow

```
Alice                                    Bob
  |                                        |
  | [Display SAS: emoji1-emoji2-...]       |
  |                                        |
  |<======= Out-of-band channel ==========>|
  |         (voice call, Signal)           |
  |                                        |
  | [User confirms SAS matches]            |
  |                                        |
  | [Record the peer identity key verified]|
  |                                        |
```

---

## Appendix: Constants

### Cryptographic Parameters

| Parameter | Value |
|-----------|-------|
| AES Key Size | 256 bits |
| AES-GCM IV Size | 96 bits |
| AES-GCM Tag Size | 128 bits |
| ECDH Curve | P-384 |
| ECDH Shared Secret | 384 bits (x-coordinate) |
| ECDSA Curve | P-384 |
| ECDSA Hash | SHA-384 |
| MLS Ciphersuite (groups) | 0x0007 MLS_256_DHKEMP384_AES256GCM_SHA384_P384 |
| HKDF Hash | SHA-256 |
| HMAC Hash | SHA-256 |
| Chain Key Size | 256 bits |
| Message Key Size | 256 bits |
| SAS Output | 96 bits (16 emoji / 24 hex chars) |

### Protocol Limits

| Parameter | Value |
|-----------|-------|
| Max Skip (DoS protection) | 100 messages |
| Max Skipped Keys (global, FIFO eviction) | 1000 |
| Max Message Age (sender `ts` to local arrival) | 5 minutes |
| Future Tolerance (clock skew) | 30 seconds |
| Handshake Timeout | 30 seconds |
| Max Room TTL | 1440 minutes |
| Max Participants (group) | 20 |
| Max Image Size | 300 KB |

### AAD Field Types

| Type | Value | Size |
|------|-------|------|
| ROOM_ID | 0x01 | Variable (UTF-8) |
| SENDER_ID | 0x02 | Variable (UTF-8) |
| TIMESTAMP | 0x03 | 8 bytes (BigUint64, **little-endian**) |
| NONCE | 0x04 | 16 bytes |
| MESSAGE_NUMBER | 0x05 | 8 bytes (BigUint64, **little-endian**) |
| MESSAGE_TYPE | 0x06 | Variable (UTF-8) |
| RATCHET_COUNT | 0x07 | 8 bytes (BigUint64, **little-endian**) |
| PREVIOUS_CHAIN_LENGTH | 0x08 | 8 bytes (BigUint64, **little-endian**) |

**Endianness note.** The current reference implementation produces the
BigUint64 fields by writing them through `BigUint64Array(...).buffer`,
which yields the native byte order. On every browser platform PinChat
runs on today this is little-endian; the wire format is therefore
little-endian for those four fields. The DH-header signature canonical
(`pinchat-drheader-v3 || len:u16_be || dh || pn:u32_be || n:u32_be ||
rc:u32_be`) uses an explicit big-endian convention for its `len`, `pn`,
`n` and `rc` fields; that is a separate canonicalisation and the
asymmetry is intentional. Note that the same three counters are encoded
twice with different widths: 8-byte BigUint64 in the AAD, 4-byte u32 in
the signature canonical. A future non-JavaScript client MUST emit AAD
numeric fields in little-endian to remain interoperable. Unifying width
and endianness across both structures is F-09 in the Backlog.

---

## Removed in v1

The following legacy mechanisms from the v0 implicit protocol have been removed:

- **`dh_ratchet` message type**: the Double Ratchet rotation no longer
  requires a dedicated message. DH key rotation piggybacks on every message
  via the signed `{dh, sig}` fields in the header. The server has been
  cleaned of the relay branch that used to forward these messages.
- **JWT in `?token=` query string**: replaced by `Sec-WebSocket-Protocol`
  subprotocol auth. The query-string path is gone.
- **Optional `header` on `message`/`image`**: mandatory in v1. Serde rejects
  any envelope that omits it.

---

## Backlog: wire-format items deferred to a future protocol bump

The third-pass audit's `v0.3.0` proposal was originally a wire-format hard
cut bundling six items. Five turned out to be defense-in-depth without a
concrete current exploit; in v0.3.0 we shipped only the SAS overhaul,
which is a client-coordinated change and does NOT touch the wire.

Of the four items that were still open at that point, two have since
shipped as part of the DH-header signature v2 work. They are kept here
with their status so the history stays legible and so nobody re-files
them.

### Shipped

- **F-06 (SHIPPED)** - `pn` (previous-chain length) is now in the message
  AAD as `PREVIOUS_CHAIN_LENGTH = 0x08`, appended last in the TLV
  sequence. An active relay can no longer flip `pn` in transit: the AEAD
  tag fails. `pn` is additionally inside the DH-header signature
  canonical, so the field is now covered twice and independently.

- **F-03 (PARTIALLY SHIPPED)** - the canonical tag was bumped to
  `"pinchat-drheader-v2"` and the canonical itself widened from
  `dh_raw || rc` to `dh_raw || pn || n || rc`, which closes the
  header-counter tampering surface. What F-03 originally asked for was
  NOT implemented: the canonical still does not bind `room_id`, and it
  still does not bind the sorted identity public key pair. The signature
  proves "the identity-key holder produced this DH public key at this
  ratchet round and message number", not "within this session". Not
  directly exploitable today (DH keys are uniform over 2^256, so the
  binding gap is fragile-not-broken), but a future feature that allowed
  parallel sessions sharing an identity could turn it into a
  cross-session graft. Note the cost of closing it went up: the `v2`
  tag is already spent on the narrower canonical, so a full F-03 needs
  a third domain tag.

### Still open

Both remaining items require a wire-format change, so they ship together
at the next bump (group chat, MLS migration, a non-JS client, or a
concrete attack against one of them). Neither is rated higher than LOW
by any audit pass.

- **F-08** - Add `v` (protocol version) to the message AAD.
  Pure defensive: today the outer envelope rejects `header.v != 1`,
  so the version check is fail-closed at the envelope layer. Adding
  it to AAD prevents a future v2-with-same-AAD-shape from
  cross-decrypting v1 ciphertext.
  AAD field type: `PROTOCOL_VERSION = 0x00`.

- **F-09** - Unify width and endianness throughout. Today the message
  AAD encodes numeric fields as 8-byte BigUint64 via JavaScript's
  `BigUint64Array(...).buffer`, which yields native byte order
  (little-endian on every browser PinChat runs on). The DH-header
  signature canonical encodes the same counters as 4-byte big-endian
  u32. The asymmetry is intentional and documented in the appendix; the
  costs are a usability footgun for any future non-JavaScript client,
  and a width mismatch in which a header counter at or beyond 2^32
  wraps in the signature input while the AAD carries it in full. The
  fix is a one-line change in the AAD encoder plus the corresponding
  PROTOCOL.md table.
