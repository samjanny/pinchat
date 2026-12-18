# MLS / TreeKEM - custom implementation

Branch: `experimental-groups-custom`

This branch implements **MLS (RFC 9420) + TreeKEM** from scratch, with no
vendored cryptographic libraries. All secret-dependent cryptographic
operations use the browser's WebCrypto API (HMAC-SHA384, ECDH/ECDSA P-384,
AES-GCM), which is already used by the 1:1 crypto path.

## Ciphersuite

We commit to a single MLS ciphersuite:

    0x0007 - MLS_256_DHKEMP384_AES256GCM_SHA384_P384

Rationale: every primitive is already in the PinChat TCB, natively exposed
through WebCrypto, and the ciphersuite is a first-class citizen of RFC 9420.
See [`ciphersuite.js`](ciphersuite.js) for the full profile.

PinChat 0.9.4 and earlier used 0x0002
(MLS_128_DHKEMP256_AES128GCM_SHA256_P256). The profile moved to P-384,
SHA-384 and AES-256-GCM when the 256-bit curves were retired; a KeyPackage
or a Welcome of another ciphersuite is refused. Everything RFC 9420 calls
Hash or MAC now uses SHA-384 (`Labeled.hash`, `HPKE.hmac`), so secrets,
transcript hashes, tree hashes, MACs and KeyPackage references are 48 bytes.
Three PinChat values outside the RFC keep SHA-256 and 32 bytes, because
their width is part of the invite link and of the relay transport
(`Labeled.sha256`, `HPKE.hmacSha256`): the creator-key pin, the commit
reference and the KeyPackage bootstrap proof. The displayed fingerprints
are SHA-256 as well.

RFC 9180 deterministic P-384 key derivation imports each candidate scalar as
an opaque, non-extractable PKCS#8 WebCrypto key. Native ECDH derives the public
x-coordinate and native ECDSA selects its public y-coordinate. The small
[`p384.js`](p384.js) helper performs only public point decompression; secret
scalars are never processed by hand-written JavaScript elliptic-curve
arithmetic.

PinChat further narrows the ciphersuite's ECDSA signature acceptance to
canonical, completely consumed ASN.1 DER with P-384 scalars in range and a
low-S value. Generated signatures are normalized to low-S; received high-S
signatures are rejected rather than normalized. This removes the equivalent
`(r, s)` / `(r, n-s)` byte-level malleability from MLS authenticated and
transcript structures. Low-S is a PinChat profile restriction, not an MLS
requirement, so high-S signatures from otherwise conforming implementations
are intentionally not interoperable.

## Foundation (landed)

| Module                                   | Status | Tests                                                                                  |
| ---------------------------------------- | :----: | -------------------------------------------------------------------------------------- |
| [`ciphersuite.js`](ciphersuite.js)       |   ✅   | -                                                                                      |
| [`tree-math.js`](tree-math.js)           |   ✅   | [`test-mls-tree-math.js`](../../../tests/test-mls-tree-math.js)                        |
| [`codec.js`](codec.js)                   |   ✅   | [`test-mls-codec.js`](../../../tests/test-mls-codec.js)                                |
| [`hpke.js`](hpke.js)                     |   ✅   | [`test-mls-hpke.js`](../../../tests/test-mls-hpke.js)                                  |
| [`key-schedule.js`](key-schedule.js)     |   ✅   | [`test-mls-key-schedule.js`](../../../tests/test-mls-key-schedule.js) (IETF vectors)        |
| [`signature.js`](signature.js)           |   ✅   | [`test-mls-crypto-basics.js`](../../../tests/test-mls-crypto-basics.js) (IETF vectors) + [`test-mls-signature-canonical.js`](../../../tests/test-mls-signature-canonical.js) (strict DER/low-S + state rollback) |
| [`labeled.js`](labeled.js)               |   ✅   | [`test-mls-crypto-basics.js`](../../../tests/test-mls-crypto-basics.js) (IETF vectors)      |
| [`transcript-hashes.js`](transcript-hashes.js) | ✅ | [`test-mls-transcript-hashes.js`](../../../tests/test-mls-transcript-hashes.js) (IETF vectors) |
| [`nodes.js`](nodes.js)                   |   ✅   | [`test-mls-tree-hash.js`](../../../tests/test-mls-tree-hash.js) (IETF vectors)               |
| [`tree-hash.js`](tree-hash.js)           |   ✅   | [`test-mls-tree-hash.js`](../../../tests/test-mls-tree-hash.js) (IETF vectors)               |
| [`parent-hash.js`](parent-hash.js)       |   ✅   | [`test-mls-parent-hash.js`](../../../tests/test-mls-parent-hash.js) (round-trip + splice rejection) |
| [`ratchet-tree.js`](ratchet-tree.js)     |   ✅   | [`test-mls-ratchet-tree.js`](../../../tests/test-mls-ratchet-tree.js) (IETF vectors)         |
| [`p384.js`](p384.js)                     |   ✅   | [`test-mls-treekem.js`](../../../tests/test-mls-treekem.js) (native deterministic key recovery + IETF update-path vectors) |
| [`tree-kem.js`](tree-kem.js)             |   ✅   | [`test-mls-treekem.js`](../../../tests/test-mls-treekem.js) (IETF vectors: 62 update_paths × DeriveSecret/path closure + commit_secret + keypair-pub matches across filtered direct path) |
| [`group-context.js`](group-context.js)   |   ✅   | [`test-mls-key-package.js`](../../../tests/test-mls-key-package.js) (IETF vectors)           |
| [`key-package.js`](key-package.js)       |   ✅   | [`test-mls-key-package.js`](../../../tests/test-mls-key-package.js) (IETF vectors)           |
| [`mls-message.js`](mls-message.js)       |   ✅   | [`test-mls-key-package.js`](../../../tests/test-mls-key-package.js)                          |
| [`group-info.js`](group-info.js)         |   ✅   | [`test-mls-welcome.js`](../../../tests/test-mls-welcome.js) (IETF vectors, signature verify) |
| [`welcome.js`](welcome.js)               |   ✅   | [`test-mls-welcome.js`](../../../tests/test-mls-welcome.js) (IETF vectors, end-to-end decrypt) |
| [`secret-tree.js`](secret-tree.js)       |   ✅   | [`test-mls-secret-tree.js`](../../../tests/test-mls-secret-tree.js) (IETF vectors, 334 asserts) |
| [`framing.js`](framing.js)               |   ✅   | [`test-mls-framing.js`](../../../tests/test-mls-framing.js)                                   |
| [`proposal.js`](proposal.js)             |   ✅   | [`test-mls-proposal.js`](../../../tests/test-mls-proposal.js) (IETF vectors)                  |
| [`commit.js`](commit.js)                 |   ✅   | [`test-mls-proposal.js`](../../../tests/test-mls-proposal.js) (IETF vectors)                  |
| [`public-message.js`](public-message.js) |   ✅   | [`test-mls-public-message.js`](../../../tests/test-mls-public-message.js) (IETF end-to-end)   |
| [`private-message.js`](private-message.js) | ✅   | [`test-mls-private-message.js`](../../../tests/test-mls-private-message.js) (IETF end-to-end) |
| [`group.js`](group.js)                   |   ✅   | [`test-mls-group.js`](../../../tests/test-mls-group.js) + [`test-mls-group-add.js`](../../../tests/test-mls-group-add.js) + [`test-mls-group-add-3leaf.js`](../../../tests/test-mls-group-add-3leaf.js) + [`test-mls-group-remove.js`](../../../tests/test-mls-group-remove.js) (N-leaf Add/Remove + PSK binding) |

The codec matches RFC 9000 QUIC varint vectors; HKDF-SHA384 matches the
vendored Wycheproof `hkdf_sha384` vectors; DHKEM is validated by Encap/Decap
symmetry plus HPKE Seal/Open AEAD tamper tests, and end to end by the IETF
TreeKEM and Welcome vectors. Key schedule, psk_secret, RefHash, and the
confirmed/interim transcript-hash chain are verified byte-for-byte against
the IETF reference vectors in
[`tests/vectors/mls/`](../../../tests/vectors/mls/) for ciphersuite 0x0007.

Ratchet trees are RFC 9420 full trees: the leaf count is always a power of
two, an Add takes the leftmost blank leaf or doubles the tree, and a Remove
halves it while the right subtree has no member. `tree-math.js` refuses any
other leaf count instead of computing the left-balanced shape of early MLS
drafts (PinChat 0.9.2 and earlier used that shape, which gave non-RFC trees,
tree hashes and secret trees whenever the member count was not a power of
two). The IETF `tree-math.json` vectors only contain power-of-two trees, so
they could not detect that; the shape is now also checked against RFC 9420
Appendix C and against `tree-operations.json` (Add, Update and Remove on
trees whose wire length is not a full width, compared by tree bytes; those
vectors exist for ciphersuite 1 only, so their SHA-256 tree hashes are not
compared, and the SHA-384 tree hash is pinned by `tree-validation.json`). `psk_secret.json` is checked by composing the RFC 9420 section 8.4
derivation from the library primitives; PinChat itself never sends PSK
identifiers (see the PSK bullet below).

## End-to-end status

The browser-facing flow runs entirely over MLS for group rooms:

- 1-to-N **Add / Commit / Welcome** with filtered direct-path encryption.
  Creator commits each new member; existing members apply incoming Commits
  via `Group.processCommit`, walking the UpdatePath from the LCA up to root
  and storing parent keypairs for subsequent epochs.
- **Remove** commits invoked by the creator on `userleft` blank the
  departing member's leaf and its full direct path, then re-key the
  committer's path. The removed member's stale state cannot decrypt
  any subsequent epoch traffic. `processCommit` surfaces a distinct
  `removed from group` error if our own leaf was blanked.
- **Bootstrap-key binding via PSK.** The URL fragment is HKDF-derived
  into a 32-byte PSK that's injected into every epoch transition
  (`KeySchedule.deriveEpoch.pskSecret` and `Welcome.deriveWelcomeSecret`).
  It stays 32 bytes under SHA-384: it enters HKDF-Extract as input keying
  material, whose length is free. A group without an invite PSK uses the
  RFC default of Nh (48) zero bytes.
  Before the creator constructs an Add, the publisher must also attach
  an HMAC-SHA256 possession proof over the exact KeyPackage, authenticated
  group/creator pins, and stable relay sender ID. A peer without the URL
  key therefore cannot consume an MLS leaf/epoch merely by publishing a
  structurally valid KeyPackage; a wrong-key joiner also fails the Welcome
  AEAD tag before reaching GroupInfo.
- The orchestrator (`mls-session.js`) tags every application payload with
  one byte (`0x01` text / `0x02` image), so images travel the same MLS
  path as text without falling back to the 1:1 Double Ratchet. KeyPackages
  are proof-bound to the relay's `sender_id` (one leaf per WebSocket sender).
- **Ordered-control recovery is ACK-bounded.** The relay retains a bounded
  total order for lifecycle, KeyPackage, Proposal, Commit, and Welcome
  controls. Resume cursors are monotonic; replay is delivered in 16-entry
  windows and each window must be applied and cumulatively ACKed before the
  next is released. A member that stalls for 60 seconds or 64 controls is
  removed from the pruning quorum, so it cannot freeze the room's log.
  Locally-authored controls are retained in a bounded page-memory queue until
  their exact server-sequenced echo arrives. Controls created during a
  transient socket gap are retried after `mlssync`; in particular, an Add
  Welcome cannot be lost if the connection drops immediately after the Add
  Commit's acceptance echo. A control that fails validation is consumed and
  never replayed; one that fails for a transient local reason is replayed
  from the unchanged cursor. The split is by type, not by error text: any
  Error raised while a Group entry point processes the control's bytes is a
  deterministic rejection, and only failures explicitly marked transient by
  the code that raised them (for example a failed roster digest or a
  transport hand-off) are replayed.
- **Joining between a Commit and its Welcome.** The relay may sequence a
  member's Update proposal for the new epoch between the Add Commit that
  admits a joiner and that joiner's Welcome. The joiner keeps a bounded
  number of such proposals (2 per relay sender, 40 in total) whose
  cleartext group_id and epoch match its pending Add, and authenticates
  them into its proposal store right after joining, so it can resolve a
  later Commit that folds them by reference.
- **Forward secrecy within the epoch.** Application AEAD keys come from
  stateful per-sender chains (`Group._chainKeyNonce`): only the current
  chain position's secret is kept (overwritten as the chain advances),
  consumed keys are deleted, and keys for skipped generations live in a
  bounded single-use cache (256 per chain, FIFO-evicted and zeroed on
  eviction). A replayed ciphertext is rejected because the key for a
  consumed generation no longer exists; the per-epoch `(leaf, generation)`
  set is retained as defense-in-depth. Out-of-order tolerance: up to 256
  generations of forward jump per message. This also makes decryption
  O(1) per message instead of O(generation).
- **Signed generation binding.** Key deletion does not stop a member:
  every member holds every sender's SecretTree chain, and the FramedContent
  signature does not cover the sender_data generation, so a member could
  re-encrypt another member's signed message at that sender's next
  generations, have it accepted as fresh, and make the sender's real
  messages look like replays. The application content therefore starts
  with the sender's generation (u32, big-endian), inside the signed and
  encrypted payload, and a receiver accepts it only at that exact
  generation. A refused copy does not advance the receive chain. This is a
  PinChat profile rule on top of RFC 9420 and changes the group application
  wire format.
- **E2E sender attribution and visual identity.**
  `decryptApplicationMessage` returns both the signature-verified sender
  leaf index and the exact LeafNode signature key that authenticated the
  plaintext. `mls-session.js` derives a SHA-256 fingerprint from that key;
  the visible `Creator` / `Member` label contains an 80-bit prefix and its
  tooltip carries the full 256-bit fingerprint. The sidebar is rebuilt only
  from non-blank leaves in the authenticated ratchet tree. Relay
  `sender_id` values remain routing/presence metadata: they cannot create,
  remove, or rename a roster entry or message author. A changed route still
  raises a diagnostic warning without changing the displayed key identity.
- **Previous-epoch grace window.** On every epoch transition the
  outgoing epoch's decrypt-only context (old tree, old secrets, old
  chains) is retained for 60 seconds, so application messages already
  in flight when the Commit landed still decrypt (once; same replay
  and signature checks, enforced under the OLD group context) instead
  of being lost. At most one previous epoch is retained; its key
  material is zeroed at expiry or on the next Commit.
- **Periodic PCS rotation.** Every ~10 minutes (with jitter) the
  creator broadcasts a path-only Commit (empty proposal list plus
  UpdatePath, RFC 9420 compliant) re-keying its own leaf and direct
  path, and folds in any pending member Update proposals. This heals
  leaked epoch-level secrets in membership-stable groups. A member cannot
  switch the rotation off: an Update whose new encryption_key equals that
  of an Update already stored for the epoch is refused by every member (so
  copying another member's fresh key from the wire no longer makes every
  fold fail), and if folding the queued Updates fails for any other reason
  the creator commits path-only. Up to 0.9.2 one member could freeze the
  rotation for the rest of the epoch this way.
- **Parent-hash chaining and imported-tree validation (§§7.3, 7.9).**
  Every Commit computes the top-down parent-hash chain over the
  committer's direct path (`parent-hash.js`), stamps each parent node's
  `parent_hash`, and binds the committer's commit-source LeafNode to it
  before signing. Existing members verify the newly applied path. A
  Welcome joiner performs the stronger whole-tree check required by the
  RFC: every non-blank LeafNode signature is verified with the correct
  source-dependent TBS, every non-blank parent must be reachable through
  exactly one valid parent-hash chain, `unmerged_leaves` metadata is
  checked, and signature/HPKE public keys must be unique. The
  `GroupInfo.signer` binding is fail-closed when no Commit was observed.
  `ParentHashInput.original_sibling_tree_hash` removes unmerged leaves
  from both leaf slots and parent metadata before hashing.
- **Per-member PCS via Update proposals.** Each non-creator member
  periodically sends an `Update` proposal (RFC 9420 §12.1.2): a fresh
  leaf HPKE keypair signed with its existing identity key. The creator
  folds the proposal into its next Commit (installing the new leaf
  and blanking that leaf's direct path) and the proposing member swaps in
  the fresh private key when the Commit lands (`processCommit` reports
  `selfUpdated`). Because the leaf encryption key is separate from the
  signature/identity key, a member whose leaf key was compromised can
  still authenticate the proposal and rotate to a key the attacker does
  not hold, so post-rotation traffic is unrecoverable to the attacker.
  Single-committer is preserved (only the creator commits), so there
  are no concurrent-commit forks.
- **KeyPackage admission.** Only the creator compares a KeyPackage
  Lifetime with its clock, when it admits the joiner, with a 5-minute skew
  margin; members applying the signed Add and joiners importing the tree
  check only the bounded 24-hour range, so one member's clock running
  behind can no longer desynchronise it. LeafNodes are bounded to 1 KiB and
  KeyPackages to 2 KiB, and an Add whose Welcome ratchet_tree or Commit
  would exceed the relay limits (64 KiB and 128 KiB) is refused before it
  is staged, so inflated KeyPackages cannot make later Welcomes
  undeliverable.
- The Rust server stays cryptographically blind: it allowlists MLS wire
  formats, enforces canonical bounded Base64url transport fields, restricts
  the `ratchet_tree` side-channel to Welcome, and shallowly reads the signed
  PublicMessage framing only to distinguish Proposal from Commit for rate
  limiting. Signature, membership, tree, and key-schedule validation remains
  entirely client-side.

Verified by `tests/test-mls-group-add-3leaf.js` (N-leaf Add),
`tests/test-mls-group-remove.js` (Remove + post-remove Add),
`tests/test-mls-imported-tree.js` (malicious-committer Welcome trees), and
`tests/test-mls-visual-identity.js` (relay/MLS identity separation).
Together these exercise PSK rejection, replay rejection, group_id
mismatch, KeyPackage and LeafNode tamper rejection, whole-tree
parent-hash validation, key uniqueness, removal-blanks-leaf, and
removed-member loss-of-access. Standalone member Updates are authenticated
and stored by every current member; creator Commits carry their RFC 9420
ProposalRefs, and each recipient re-verifies the exact current-epoch
AuthenticatedContent before applying the referenced leaf update.

## Known gaps (post-MVP)

- **Creator is a single point of failure.** Only the creator commits
  (Add/Remove) and its group state lives in memory only. The creator
  role itself survives a same-tab reload through sessionStorage, but the
  group does not: `_start()` would mint a fresh group with a new group_id
  that existing members and the pinned invite link both reject. If the
  creator leaves or reloads, remaining members can keep chatting in the
  current epoch but nobody can join or be removed any more; the group must
  be re-created from a fresh room. The chat page now installs a
  `beforeunload` guard for a creator with members, so an accidental reload
  is prompted rather than silent, and tells the creator to keep the tab
  open when the group is established. If a reload happens anyway, the
  creator start finds the group pins already attached to its fragment (a
  fresh creator has none) and refuses to mint a second group behind the
  same link: the composer locks, the page says the group has ended and
  offers a new room, instead of splitting members between two groups that
  cannot read each other. Surviving a reload for real would mean
  persisting epoch secrets and the creator's signature key, which is a
  deliberate product decision, not a fix.
- **Relay-reported departures are challenged, not trusted.** `userleft`
  comes from the relay and is unauthenticated. The creator no longer
  commits a Remove on it directly: it sends the reported member a liveness
  ping carrying a fresh random nonce as an MLS application message, and
  removes only if no authenticated pong from that leaf carrying that nonce
  arrives within the grace window (20 s by default) that follows a ping
  actually sent. A ping blocked by a pending Commit is retried, never
  counted as an unanswered challenge, and a timer left from an earlier
  attempt, or from an earlier challenge to the same member, ends nothing:
  each timer acts only for the arming that set it. Other messages from the leaf are
  not a presence proof, because they may have been written before the
  departure and delivered late. A relay can still suppress the pong
  for the whole window, which is indistinguishable from a real departure
  and is the irreducible residual with an untrusted relay; what it can no
  longer do is land a permanent eviction with one forged frame, and the
  creator is told when a "departed" member answers.
- **No out-of-band verification ceremony.** Group identities are fresh
  per-session signature keys whose credential is the key itself. Their key
  fingerprints prevent the relay from substituting a visual nickname, but
  they do not assert a human name and there is no SAS equivalent or identity
  continuity across a page reload. A live page can reclaim the same relay
  `sender_id` during the short, server-authenticated reconnect grace period,
  while an expired/missing resume credential is rejected fail-closed for
  MLS. Peer admission rests on the URL-fragment PSK (the link is the
  capability), authenticated LeafNodes, and the creator's membership
  decisions; users do not currently compare fingerprints out of band. The
  chat page says so: once the group is established it shows an
  "Identities not verified" notice pointing at the fingerprints, so the
  padlock badges never imply a check that did not happen.
- **Filtered direct path on the wire (section 7.6).** Every Commit emits and
  re-keys the creator's *full* direct path, with an empty
  `encrypted_path_secret` list where the copath sibling resolution is
  empty, instead of skipping those nodes as RFC 9420 does with the filtered
  direct path. Our `processCommit` accepts that shape symmetrically. The
  two agree only while every copath subtree of the creator holds a member.
  That stops being true after a Remove leaves a copath subtree empty (for
  example the creator's sibling leaf): RFC 9420 would leave that parent
  blank and omit its UpdatePathNode, while PinChat populates it, so the
  UpdatePath bytes, the tree, its tree hash and the parent hashes all
  differ. PinChat is therefore not wire-compatible with another MLS
  implementation here.
- **Update proposal identity rotation.** Member Update proposals
  re-key the leaf ENCRYPTION key but must keep the same signature key
  (`verifyUpdateLeafBinding` rejects signature-key rotation). Rotating
  the long-term identity/signature key mid-group is not supported;
  compromise of a member's signature key is an identity compromise
  that MLS PCS does not repair (the attacker can sign as that member
  until removed).
- **Joiner-side transcript-hash re-derivation (RFC §5.3).** A new
  joiner cannot independently re-derive
  `confirmed_transcript_hash[n]` because they don't have
  `interim_transcript_hash[n-1]` - that depends on the prior epoch's
  state, which they never observed. The joiner therefore TRUSTS the
  CTH carried in the GroupInfo, gated only by the M-1 binding
  (`GroupInfo.signer === Commit.sender`). A creator that equivocates
  by sending different CTH values to members vs. joiners will be
  detected at the next Commit's transcript-hash chaining, but not at
  Welcome time. This is a fundamental limitation of MLS Welcome.
- **Constant-time HMAC compare.** `verifyMembershipTag` and the
  `confirmation_tag` check use byte-XOR/OR loops that are
  intent-constant-time but JS engines and JIT make zero guarantees.
  WebCrypto offers no `timingSafeEqual` in browsers; this is
  unfixable without a native primitive. Practical exploitation
  requires sub-microsecond timing over a noisy network.
- **Replay state across page reload.** `consumedByLeaf` lives in
  memory only. On reload, the user re-establishes the MLS session
  with a fresh KeyPackage -> fresh Welcome -> fresh epoch state, so
  the previous epoch's `(leaf, generation)` tuples become irrelevant
  (the encryption_secret has changed). Replay across reload is moot
  in our architecture because we don't survive reloads, we re-join.
- **Tree capacity.** After `Remove`, the target leaf and its direct
  path are blanked at the same indices, and the tree is halved while its
  right subtree has no member (RFC 9420 section 12.1.3). A subsequent `Add`
  reuses the leftmost blank leaf before doubling the tree. The PinChat
  group profile enforces a maximum of 20 members, in a full tree of at most
  32 leaves, in creation, Commit processing, and Welcome import.
- **`ratchet_tree` GroupInfo extension.** The new joiner currently
  receives the serialised tree as a side-channel field on the Welcome
  envelope; the standardised extension path is unimplemented. The
  side channel uses the RFC 9420 section 12.4.3.3 encoding of that
  extension: trailing blank nodes are omitted, the joiner refuses a tree
  that ends with a blank node and pads it to the next full-tree width.
- **`hashes.json.signed`.** The operator re-signs locally with their
  ECDSA key whenever a protected static asset changes.

## Test vectors

IETF-maintained MLS test vectors are cached under
[`tests/vectors/mls/`](../../../tests/vectors/mls/) so the suite runs offline.
Upstream: `mlswg/mls-implementations` on GitHub (directory `test-vectors/`).

## Running the tests

    node tests/run-all-tests.js                      # everything
    node tests/run-all-tests.js mls-tree-math        # single suite
    node tests/run-all-tests.js mls-codec
    node tests/run-all-tests.js mls-hpke
    node tests/run-all-tests.js mls-key-schedule
