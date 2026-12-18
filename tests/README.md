# Signal Protocol Test Suite

This directory contains cryptographic test suites for PinChat's Signal Protocol implementation, verifying the correct behavior of the Double Ratchet algorithm.

## Test Suites

### Chain Ratchet (`test-chain-ratchet.js`)

Tests the symmetric key ratchet (ChainRatchet class) which provides **Perfect Forward Secrecy (PFS)**.

| Test | Description |
|------|-------------|
| Basic Initialization | Chain initializes with 32-byte key, counter=0 |
| Message Key Derivation | Derived keys are unique and counters sequential |
| Deterministic Derivation | Same input always produces same output |
| Chain Ratchet Forward | Chain key changes after ratchet (one-way) |
| Bidirectional Symmetry | Alice.send === Bob.receive symmetry |
| Sliding Window | Pre-derives 16 future keys |
| Out-of-Order Retrieval | Can retrieve keys from window |
| Encrypt/Decrypt | End-to-end encryption with derived keys |
| Chain Reset | All state cleared on reset |
| Invalid Initialization | Rejects invalid key material |

### Double Ratchet (`test-double-ratchet.js`)

Tests the full Double Ratchet algorithm (DH + Symmetric) which provides both **Perfect Forward Secrecy (PFS)** and **Post-Compromise Security (PCS)**.

| Test | Description |
|------|-------------|
| Basic Initialization | Both parties initialize correctly |
| Single Message | Alice sends one message to Bob |
| Multiple Messages | Multiple messages without DH ratchet |
| Ping-Pong Conversation | DH ratchets trigger on direction change |
| Wrong Room ID | AAD mismatch causes decryption failure |
| Message Replay | Replay attacks detected and rejected |
| Long Conversation | 20-message stress test |
| State Destruction | All state cleared on destroy |

### PFS handshake separation (`test-pfs-key-separation.js`)

Drives the production handshake (v3, P-384) and Double Ratchet handoff.
It proves the initial secret and captured initial-chain ciphertext are not
recoverable after cleanup for either role, using recorded handshake public
keys. It also covers atomic peer-state commit, signed off-curve points,
refusal of the older versions (v1, and v2 with its P-256 keys) and of P-256
keys inside a v3 envelope, strict envelope schema, transcript tampering, and
cleanup of all ECDH-manager key references.

### Known-answer tests (`test-kat.js`)

Pins the ratchet KDF schedule, chain progression, authenticated DH-header
encoding, canonical handshake-v3 transcript, and SAS v5. SAS uses fixed valid
P-384 public inputs ([1]G to [7]G) with expected output
`32c6413c9d59a8b34d48c561`. The expected values were computed outside the
client code.

## Running Tests

```bash
# Run all tests
node tests/run-all-tests.js

# Run only chain ratchet tests
node tests/run-all-tests.js chain

# Run only double ratchet tests
node tests/run-all-tests.js double

# Run only the handshake/PFS regression suite
node tests/run-all-tests.js pfs
```

### Cryptography in the browsers (`crypto-browser/run.js`)

Not part of `run-all-tests.js` or of CI: it needs Chromium and Firefox.

```bash
node tests/crypto-browser/run.js            # both browsers
node tests/crypto-browser/run.js firefox    # one of them
```

Serves `static/` on localhost, loads the cryptographic scripts of `chat.html`
with their integrity attributes in a headless browser, and runs a 1:1 session
(identities stored in and restored from IndexedDB, handshake, SAS, messages
across DH ratchet steps) and an MLS group of three (DeriveKeyPair compared
with Node's result, Add, Welcome, Update, messages). It exists because the
browsers have their own WebCrypto: importing a derived P-384 scalar from
PKCS#8 without its public key, and keeping a non-extractable P-384 key in
IndexedDB, are not the code Node runs.

### Client and relay together (`relay-browser/run.js`)

Not part of `run-all-tests.js` or of CI: it needs Chromium and the relay
built with `cargo build`.

```bash
cargo build && node tests/relay-browser/run.js
```

Starts the relay from the working tree and opens the real pages in a
headless Chromium: a 1:1 room created on the home page and joined through
its invite link (handshake, the same security code on both sides, messages
both ways), then a group of three (KeyPackage, Add Commit and Welcome
through the relay, messages from the creator and from the last member).
The other suites test the client against a stand-in relay and the relay
against hand-written frames; this is the one place where the two meet, so
it is what notices when they stop agreeing on a size or a hash.

## Test Vectors

The `vectors/` directory contains Signal Protocol test vectors in JSON format for cross-implementation verification.

## Requirements

- Node.js 16+ (for WebCrypto API support via `crypto.webcrypto`)
- No external dependencies (uses built-in `crypto` module)
