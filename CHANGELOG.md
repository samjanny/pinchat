# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Dates are the repository-local commit dates; entries are curated for user-visible impact
rather than being a 1:1 mirror of `git log`.

## [Unreleased]

### Changed - P-384 replaces P-256 in the end-to-end protocols

Advisories of December 2026 told operators to leave the 256-bit elliptic
curves. No attack had been published; P-384 is native to WebCrypto in every
supported browser, so the client moved without taking on a library. This
is a change of curve, not post-quantum cryptography: a hybrid key exchange
with ML-KEM is a later step.

- **1:1 chats.** The handshake envelope is version 3: the layout of version
  2 with P-384 keys (97 bytes), a 96-byte ECDSA signature with SHA-384 and
  the transcript tag `pinchat-handshake-v3`. The shared secret is the
  48-byte x-coordinate; root and chain keys are derived from it with
  HKDF-SHA256 as before and stay 256 bits. The Double Ratchet rotates P-384
  keys, and the header signature tag is `pinchat-drheader-v3`. The SAS is
  v5: the v4 derivation over the P-384 keys, under new labels.
- **Identity keys.** Per-room ECDSA P-384 keypairs. Stored P-256 identities
  (schema version 1) are deleted the first time a chat page asks for an
  identity, and never loaded.
- **Group chats.** MLS ciphersuite 0x0007
  (MLS_256_DHKEMP384_AES256GCM_SHA384_P384) replaces 0x0002: DHKEM(P-384,
  HKDF-SHA384), AES-256-GCM instead of AES-128-GCM, SHA-384 for every hash
  and MAC of RFC 9420, ECDSA P-384 with the same canonical low-S profile.
  Checked against the IETF vectors of ciphersuite 7. `p256.js` is now
  `p384.js`. The invite-link PSK stays 32 bytes; the creator-key pin, the
  commit reference and the bootstrap proof stay SHA-256.
- **No fallback.** A client refuses a version 1 or 2 handshake by number, a
  version 3 envelope with keys of another width, and a KeyPackage or
  Welcome of another ciphersuite. Two people in one room need the same
  release, which a reload gives them.
- **Relay.** The header caps of a 1:1 message go from 100 to 140 characters
  for `dh` and `sig` (130 and 128 with P-384). The KeyPackage reference the
  relay computes and checks is the SHA-384 RefHash, 64 base64url characters
  instead of 43. Relay and client have to be deployed together, as one
  image does: a v0.9.4 relay refuses the longer header fields and
  references of this client, and this relay refuses the group references
  of a v0.9.4 client.
- **TLS when the relay terminates it itself.** Only `X25519MLKEM768` and
  `secp384r1` are offered for the key exchange; X25519 and secp256r1 alone
  are refused. This was already TLS 1.3 only (SECURITY.md said otherwise
  and is corrected). docs/reverse-proxy.md now gives the nginx setting for
  the same groups and says which certificate keys to use.
- **Tests.** Wycheproof ECDSA P-384 / SHA-384 and HKDF-SHA384 vectors
  replace the P-256 file. Two new tests that need browsers and are not in
  CI: `tests/crypto-browser/run.js` runs a 1:1 session and an MLS group in
  the WebCrypto of Chromium and Firefox, and `tests/relay-browser/run.js`
  has the real pages talk through the relay built from the tree, in a 1:1
  room and in a group of three.
- **A peer on another release.** There is no fallback, so the chat page now
  says which side has to reload when the other participant speaks another
  handshake version.

### Security - serde_json 1.0.157

serde_json goes from 1.0.145 to 1.0.157, for three advisories published on
2026-12-06 (RUSTSEC-2026-0649, -0650, -0659); one of them is a stack
overflow when a `Value` is parsed from untrusted input, and the relay parses
JSON from its clients. Only the lock file changes. The new version formats
numbers with the `zmij` crate instead of `ryu`, which is why a package is
added. `cargo audit` reports no vulnerability again.

Not changed: the signature of the release manifest that the extensions
verify is still ECDSA P-256 under the key built into the published
extensions. Replacing it needs a new signing key and an extension release.

This changes files under `static/`: the manifest has to be signed again
before the release.

## [2026-11-27] - v0.9.4, extensions 1.8.0

### Changed - the extensions read the latest signed manifest

Up to 1.7.0 each build of the extensions read the manifest of one release
tag, with the script policy of every page packaged in it, so every release
of the site needed a release of the extensions and days of store review,
during which the installed build reported the changed files of the site as
a mismatch. The extensions now read the manifest from the main branch and
build the script policy of every page from it.

- The signed manifest (format 1.3.0) lists, for every page, the scripts it
  loads, read from the page when it is signed. verify-sri.js fails when a
  signed list and the scripts the page loads differ.
- The extensions build the policy of each page from that list and the
  signed hashes (`csp-rules.js`, the same code that writes the packaged
  `rules.json`), put it in force as dynamic rules and turn the packaged
  ruleset off. Everything around the hashes stays fixed in the extensions:
  a manifest can only say which of its own signed scripts a page may run. A
  manifest whose lists name an unsigned script, an unexpected path or no
  script at all is not used. The packaged rules apply until a manifest has
  been verified, and again if the browser refuses the new ones.
- A page that does not match the manifest makes the extension ask GitHub
  again, past its cache, at most every 30 seconds. A page of a release
  signed since is loaded again under that release's policy, once.
- For 30 seconds after a change of policy, a page that was loaded under the
  replaced one is told both, so the change does not pass for a policy that
  is not in force. Checking a page again by hand compares it with the
  release it was loaded under.
- `finish-release.sh <tag>` releases the site alone. With an extension
  version as second argument it releases the extensions too, and their
  floor (`MIN_KNOWN_SEQUENCE`) moves to the new manifest's sequence.
  `package.sh` requires the floor to be the sequence of the manifest the
  packaged rules come from, and warns when main is behind it.

The trust model changes on one point. Up to 1.7.0 new code reached users
only once a new extension had passed store review; now the offline signing
key is the one gate, together with write access to the repository (see
"What This Does NOT Protect Against" in SECURITY.md).

Release order: main must not carry a manifest before the site serves it.
Push the tag, build and dry-run it on the server, then push main and switch
the site right after.

The manifest is re-signed at sequence 60 in format 1.3.0. It signs the same
53 files with the same hashes as v0.9.3 and adds the page lists, so the
site does not change and needs no new deployment. The extensions move to
1.8.0 with their floor at 60. Crate 0.9.4.

### Fixed - a manifest that cannot be used is not one that could not be obtained

A signed manifest that the extensions fetched but could not use (one
without page lists, for instance, as every manifest signed before format
1.3.0) was reported as "could not be obtained", which sent the search to
the network. The popup, and in Firefox the block page and the notice on the
page, now say that it was obtained and that this version of the extension
cannot use it.

## [2026-11-25] - v0.9.3

Fixes for the findings of an internal audit of v0.9.2 across five areas: the
1:1 cryptography, the integrity extensions and page security, the relay's
HTTP surface, the relay core and the MLS group chat. Every fix comes with a
regression test that fails on v0.9.2.

The manifest is re-signed at sequence 59, since static files changed, and
both extensions move to 1.7.0 with their pin on v0.9.3 and their floor raised
to 59: their content and background scripts changed too. A manifest signed
at sequence 58 during the release, before the last group chat fix, was never
published, and the floor keeps 1.7.0 from accepting it. The crate moves to
0.9.3.

### Security - 1:1 chat

- A relay that knew the invite link could make a different identity key
  inherit "verified" after both users had compared the SAS. It forged a
  departure and a return in the middle of a handshake, and a handshake timer
  left running tore down the live session. The verdict is now bound to the
  identity key that was compared, and stale handshake timers no longer act on
  a newer session. A peer that comes back with another key has to be verified
  again: the composer is locked, incoming messages wait, and the user is told
  that the key changed.
- Identity keys are per room. The key a relay can recover from the signatures
  in message headers no longer links the rooms that one browser opens.
- "They match" confirms only the code on screen. A code that changes while the
  dialog is open is announced and has to be confirmed again.
- Messages that waited for the SAS decision are no longer dropped as replays
  when the comparison takes more than five minutes: their age is measured
  from when they arrived.
- The stashed invite key is bound to its room. A link without a key to
  another room no longer reuses the previous room's key, nor hands it out in
  its invite link.
- The text of a relay `error` frame only selects one of the client's own
  banners and is never shown.

### Security - integrity extensions and pages

- Chromium: served markup could stay on the page through a declarative
  shadow root on `<body>`, which loaded an unsigned stylesheet and a fake
  composer that posted to the server while the state stayed "partially
  verified", or through an element named `body`. The framework guard now
  replaces the parsed body before it starts, and reads the document through
  prototype getters saved at start-up.
- The extensions inspect open and closed shadow roots. One present while a
  page is parsed makes it "unverifiable" in Chromium, and an unsigned
  stylesheet inside one fails the page. A served
  `<meta http-equiv="refresh">` stops the document.
- Forms may be submitted only by the login page: `form-action 'none'`
  everywhere else, in the extension's policy and in the relay's own.
- No page is shown as verified or partially verified without standing access
  to the site.
- The policy probe recognises its own violation by a random marker, so the
  page's first inline-handler violation is no longer ignored.
- Firefox: displayed 3xx answers are checked like any other, and the legal
  pages receive `operator.json` only when it matches the signed manifest.
- Images: the thumbnail in the JFIF header and the chunks nested in animated
  WebP frames are removed.
- CI: the SRI gate reads every script and stylesheet tag whatever the order
  of its attributes, requires integrity on each, and runs for pull requests on
  the same paths as for pushes.

### Security - relay HTTP surface

- The relay serves HTTP itself and limits connections before the WebSocket
  upgrade. Partial request heads and idle connections used to stay open with
  no deadline, and about 1250 of them were enough to exhaust a 512 MiB
  container. Now:
  - `MAX_HTTP_CONNECTIONS` (256) and `MAX_HTTP_CONNECTIONS_PER_ADDRESS` (32);
  - 10 s for the TLS handshake and for each request head;
  - 32 KiB heads, 16 KiB bodies;
  - 60 s per connection that is not upgraded;
  - HTTP/1.1 only.
- Every per-address quota (login, rooms and tokens, WebSocket connections)
  also counts the IPv6 /48, with four times the burst. Before, an attacker
  with a /48 had 65536 times the login budget.
- Proof-of-work challenges are signed by the relay and carried by the client
  instead of being cached. A flood of challenge requests can no longer evict
  the challenge an honest client is solving. Challenge lifetime and sweep
  interval are bounded to what the privacy policy states.
- `X-Forwarded-For` is parsed entry by entry, so one byte outside ASCII no
  longer moves a client into the proxy's bucket. Cookies are read from every
  `Cookie` header.
- Sessions end `SESSION_TTL_SECS` after login instead of sliding forward with
  activity, and CSRF tokens expire.
- Password hashes and `CSP_WS_HOST` are checked at startup.

### Security - relay core

- A momentarily full relay budget no longer destroys a group room, nor drops
  the join and leave notices of a 1:1 room. The relay's own join and leave
  events are counted but never refused.
- A participant that resumed and then dropped again keeps its whole
  reconnect grace period. Before, the timer of an earlier disconnect could
  end it early and, for a creator, close the group.
- A resume that finds the identity's old socket still open is refused with
  409 before its token is spent. The old socket is then probed, and if it
  stays silent for 5 s it is released, so a resume after a network change
  succeeds within seconds instead of never. The client reuses the unspent
  token once.
- MLS controls wait up to 30 s for room in the broadcast budgets, as other
  frames do, instead of closing the connection with 1013. A member replaying
  its backlog no longer holds the room's frames.
- Commits and Welcomes from members other than the creator are refused before
  the room traffic limit and count as protocol errors. A group out of
  KeyPackage references gets a typed rejection instead of a reconnect loop.
- Messages refused by the room traffic limit are reported to their sender.
- Warnings no longer name rooms, connections, tokens or Origins.

### Security - group chat (experimental, off by default)

- A member could re-encrypt another member's signed message as a new one,
  which made the real messages that followed be dropped as replays.
  Application messages now carry a signed generation.
- A presence check is answered only by a fresh pong to a ping that was
  actually sent. A member is removed only after a whole grace window of
  silence that follows that ping: never on a ping that was not sent, nor on
  a timer left from an earlier attempt or an earlier check of the same
  member.
- Clock skew between members, a proposal that arrives just before a joiner's
  Welcome, a copied Update key and oversized KeyPackages can no longer
  desynchronise members, freeze periodic re-keying or block later joins.
- Invalid controls are rejected by error type instead of by message text, so
  a malformed Welcome tree can no longer trap a joiner in a reconnect loop.
- Ratchet trees are full RFC 9420 trees for any member count, checked against
  the IETF tree-operations and psk_secret vectors. Before, they differed from
  RFC 9420 when the member count was not a power of 2.

### Changed

- The group wire format changed (signed generation, full trees): clients of
  v0.9.2 and v0.9.3 cannot share a group.
- After the update every 1:1 room gets a new identity key, so a peer sees one
  identity change, and verifies again, in a room that stays open across the
  update. A tab reloaded after the update asks for the invite link again.
- The relay refuses to start when:
  - `ROOM_BYTE_RATE_LIMIT` is below twice the encoded size of a
    `MAX_IMAGE_SIZE` image (about 3.6 times `MAX_IMAGE_SIZE`; the 8MB default
    passes);
  - a password hash is not a valid Argon2id hash;
  - `CSP_WS_HOST` is anything but `'self'` or `wss://` origins;
  - `CHALLENGE_TTL_SECS` is outside 10 to 300, or
    `CHALLENGE_CLEANUP_INTERVAL_SECS` is outside 1 to 60.
- The relay no longer serves HTTP/2. The reverse-proxy setup in
  docs/reverse-proxy.md already talks HTTP/1.1 to it.

### Known limits

- Chromium does not report the policy violations that an extension's own code
  triggers, so comparing the violated policy with the packaged one has no
  effect there.
- In Chromium the extension cannot hold back an `operator.json` that does not
  match the manifest.
- After a Remove, the group creator still sends its full direct path, where
  RFC 9420 would skip a node. static/js/mls/README.md says so.
- With direct TLS, the default `MAX_HTTP_CONNECTIONS` can take about 120 MiB
  in the worst case, more than the margin of the 512 MiB sizing. Lower it on a
  small host that is not behind a reverse proxy; SECURITY.md has the numbers.

### Documentation

- SECURITY.md, PROTOCOL.md, extensions/README.md, static/js/mls/README.md,
  `.env.example` and the privacy policy now describe the code as it is:
  - correlation between rooms;
  - SAS v4, P1363 signatures, the AAD fields, key zeroing;
  - the relay memory budgets and the connections before the upgrade;
  - TLS 1.2 and 1.3;
  - shadow roots and redirects;
  - how long proof-of-work data is kept.
- The WebSocket section of PROTOCOL.md was rewritten from the code.
- The MLS session-join suite used to stop halfway and still report success.
  It now runs to the end. The Chrome harness of the extension now loads the
  extension in Chrome 137 and later.

## [2026-11-24] - v0.9.2

The manifest is re-signed at sequence 57 and both extensions move to 1.6.0
with their pin on v0.9.2 and their floor raised to 57. Extension 1.5.1 was
packaged and attached to the v0.9.1 release but not submitted to the stores,
and 1.5.2 was never released; 1.6.0 takes their place. The server does not
change.

### Changed - the site moves to pinchat.im

The public instance is served at pinchat.im. pinchat.io answers every request
with a permanent redirect to the same address on pinchat.im until the domain
expires at the end of November 2026, and is not renewed.

- The extensions vouch for https://pinchat.im and https://www.pinchat.im
  only: host permissions, the pages they run on, the packaged script policy
  (`connect-src` names `wss://pinchat.im`) and the rules on redirects. An
  installed build up to 1.5.1 vouches for pinchat.io only; on pinchat.im it
  does nothing until it is replaced, and it refuses the redirect from
  pinchat.io as a redirect off the site. Replacing it asks once for access to
  the new site.
- The contact addresses in the operator file, the README and SECURITY.md move
  to pinchat.im. The Terms name pinchat.im as the hosted Service; the home
  page, the Privacy Policy and the rest of the Terms no longer name a domain.
- The Firefox add-on ID, `pinchat-verifier@pinchat.io`, does not change: it
  is the add-on's permanent identifier on addons.mozilla.org, not an address.

Operators of other instances are not affected: the relay takes its origins
from `CORS_ALLOWED_ORIGINS`, as before.

### Changed - check marks for the two best states, and a color for every check

In Chromium, where the page itself cannot be compared with the signed release
before it is shown, the verifier showed a blue `~` as its best state. It now
shows a yellow check mark, on the toolbar badge and in the popup, and the
popup says under it that a complete check, which also compares the page
itself, is currently possible only in Firefox. The verified state, which only
Firefox reaches, is a green check mark where it was `OK`; green stays
reserved for it.

The lines under "What was checked" in the popup are colored by their own
outcome: green when the check passed, yellow when the browser cannot make it,
amber when it could not be made, red when it failed, grey while it is not
known yet.

## [2026-11-24] - v0.9.1

The manifest is at sequence 56 and both extensions move to 1.5.1 with their
pin on v0.9.1 and their floor raised to 56. An installed build that pins an
earlier release reports a mismatch on the pages that changed until it is
replaced. v0.9.0 and extension 1.5.0 were tagged and packaged but never
deployed or published, so what is listed under v0.9.0 below reaches users
with this release.

The relay entries that follow, up to the one on the closing handshake,
change the server and its deployment only: the client, the protocol and
what is encrypted stay as they are.

Upgrade notes for operators: the container now has a fixed address and a
memory limit of 512 MiB without swap, so the dry run before an upgrade goes
through `docker-compose.dryrun.yml` (see "Docker" in README.md), and
`MAX_TOTAL_ROOMS` defaults to 500. Run the dry run before deploying.

### Fixed - the relay kept the memory of the largest image each connection had carried

The WebSocket library kept two buffers for every connection, one for reading
and one for writing, let both grow to the largest message that had passed
through and never made them smaller. Its newest release still does so on
the reading side. The relay added a copy of each message for every
receiver, and the allocator kept what was freed instead of returning it to
the system. A connection that had carried one image of 2 MiB, 3.7 MiB on
the wire, cost about 8 MiB for as long as it stayed open, and part of that
remained after it had closed.

Measured on v0.9.0 with `MAX_IMAGE_SIZE=2MB`: 200 one-to-one rooms held
3.3 GB after one image from each side, and 40 groups of 20 held 2.5 GB
after one image each. With the default limit of 300 KiB, 1000 rooms held
2.3 GB after two images from each side.

The relay now reads and writes WebSocket frames itself
(`src/ws_transport.rs`). A connection has one read buffer of 4 KiB. A
message is read into an allocation of its own size, which is freed when
the message has been handled, and it is written to every receiver from the
one allocation the room shares, with no copy for each of them. The same
three runs now end at 22 MB, 28 MB and 47 MB, and a relay that has carried
images goes back to the size of an idle one. On the wire the frames and the
size limits are the same; where the transport departs from what the
library did, it is to follow RFC 6455 more closely, as the entry on the
closing handshake below describes.

The tests cover the transport frame by frame, against the client of the
library it replaces, and through the whole relay with the largest images
sent again and again over the same connections.

### Changed - what bounds the relay's memory while messages are in flight

Messages on their way in are counted. Above 64 KiB a message is charged
from the moment its length is known, against 16 MiB for the connections of
one address and 64 MiB for the whole relay. A connection that finds no room
stops reading its socket until there is some, so the sender is slowed down
and nothing piles up.

A frame now stays in the broadcast budgets (4 MiB a room, 16 MiB an
address, 64 MiB in all) until it has been written to every receiver; it
used to leave them when each receiver had copied it. That takes as long as
the slowest receiver, so a second frame can find the budget full through no
fault of its sender: two people sending a large image at the same moment
are enough. Such a frame used to cost its sender the connection. It now
waits for up to 30 seconds, the deadline of a write, and only then is the
connection closed. While it waits the relay reads nothing more from that
connection. Members of a group who all send the largest image at once are
therefore relayed one after the other. With 200 rooms sending a 2 MiB image
from both sides in the same instant, v0.9.0 delivered 393 of 400 and held
3.4 GB afterwards; the relay now delivers all 400 and peaks at 107 MB.

The kernel's buffers of a connection are fixed at 128 KiB in each direction
(the kernel counts twice that) instead of growing to several megabytes. A
peer that does not read, or one that keeps sending into a connection the
relay has stopped reading, costs that much and no more. The other side of
it: a receiver has to take a whole frame within the 30 second deadline with
less of it parked in the kernel. Where the relay terminates TLS itself, the
largest image of 2 MiB needs a receiver of about 1 Mbit/s, where about a
third of that used to do; an image at the default 300 KiB limit needs about
0.1 Mbit/s. Behind a reverse proxy the proxy's own buffers stand in between.

On Linux with glibc the allocator is told to return large blocks to the
system as soon as they are freed.

### Added - admission control for WebSocket connections

The relay did not limit how many connections it held at once; rooms and
members did, up to 20 times `MAX_TOTAL_ROOMS`. Every connection costs memory
in the relay and, more, in the kernel's socket buffers, which the container
pays for: 10000 connections that each sent the first 63 KiB of a message
killed the relay at a 512 MB ceiling within a second.

Now a connection is admitted before its upgrade is answered, and holds its
slot until its closing handshake is over: `MAX_WS_CONNECTIONS` (400) in all,
`MAX_WS_CONNECTIONS_PER_ADDRESS` (50) for one client address, as the request
quotas identify it (the keyed hash of the address, an IPv6 address counted
as its /64), and four times that for one IPv6 /48, which a tunnel broker
hands out for free. An upgrade beyond a limit is refused with 503 (relay) or
429 (address) and `Retry-After: 30`, before anything is allocated for it,
and its single-use token is not spent. The token and room endpoints give the
same answer, as JSON with the code `RELAY_FULL` or `ADDRESS_FULL`, before
the proof of work. Nothing of this is logged. The slots are released by
dropping what holds them, whatever ends the connection: a close, an error, a
timeout, an upgrade that never completes, a cancelled task.

Measured on one CPU in a 512 MiB scope without swap, behind nginx with TLS:
800 connections asked for at once were 400 admitted and the rest refused;
after receivers that stopped reading, unfinished 1 MiB messages, 240
upgrades abandoned at every point of the handshake and every connection
closed, the relay admitted exactly 400 again; one address got 50, one /48
got 200. The 10000 connections with an unfinished 63 KiB message: 400
admitted, the rest refused, the relay at about 50 MB, every admitted one
closed with 1008 within 90 seconds although it kept sending pings.

### Changed - budgets and buffers sized for a 512 MiB relay

What a connection costs is now the unit the relay is sized in, so the
budgets that do not depend on connections were made to fit beside them:

- The kernel's socket buffers of a connection are fixed at 64 KiB in each
  direction instead of 128 KiB. Peers that stop reading, or keep sending
  while the relay waits, took about 210 KiB in each direction at 128 KiB;
  now at most 128 KiB, measured about 120 KB receiving and 45 KB sending.
  32 KiB would have halved that again, but over loopback (a relay on the
  same host as its proxy, outside a container) a 3.7 MB message then took
  1.4 to 1.8 seconds instead of 10 to 30 milliseconds: the window no longer
  held one of loopback's 64 KiB segments.
- Inbound budget 32 MiB (8 MiB an address) for messages from 64 KiB, 8 MiB
  (2 MiB) for those between 4 and 64 KiB; broadcast budget 32 MiB (8 MiB an
  address), of which frames of 64 KiB and more may take 24 MiB, so that
  pictures held by receivers that do not read leave room for text and group
  controls; MLS control log 32 MiB, and 8 MiB for the controls of one
  address, which had no share of its own: the rooms of one client could
  fill it for every group.
- The replay cache of a room keeps 32-byte keys instead of hexadecimal
  strings twice, about 137 KB when full instead of 285 KB, with the same
  behaviour. A group may consume 1024 KeyPackages over its lifetime instead
  of 4096 (133 KB instead of 537 KB); 20 members in at most 24 hours do not
  come near it.

At the defaults, with about 360 one-to-one rooms holding full replay
caches, 40 groups of 10 at the connection limit with about 12 MiB in their
control logs, and then, all at once, pictures sent to receivers that stopped
reading, unfinished 1 MiB messages and password checks, the relay's memory
reached about 200 MB (cgroup peak, kernel sockets included). When every
member of 50 full groups sent a 2 MiB image at the same moment, all of them
arrived, the slowest after 2.3 seconds, as before these changes.

A connection whose room is gone is now always closed with 1001; it could
get 1008, depending on which of its two loops noticed first.

### Changed - 500 rooms by default, and a fixed address for the relay container

`MAX_TOTAL_ROOMS` defaults to 500 instead of 1000, the number the memory
sizing above is made for. A deployment that sets it keeps its value; one
that relied on the old default now admits half as many rooms.

`docker-compose.yml` gives the container the fixed address 172.18.0.2 on its
network, so that a reverse proxy on the host can connect to it directly
instead of through the published port. That port is served by
docker-proxy, which adds two sockets to every connection; on a host with
1 GB of memory their kernel buffers took most of the memory the kernel
allows for TCP as a whole, and pictures then stalled for every connection
of the host. The published port stays for local checks. With the fixed
address the dry run before an upgrade can no longer start a second
container on that network: run it with `docker-compose.dryrun.yml`, which
leaves the container without a network, and name an existing
`docker-compose.override.yml` as well, since files given with `-f` replace
the automatic one (see "Docker" in README.md).

docs/reverse-proxy.md describes the nginx and host settings a small host
needs in front of the relay, and what they were measured to do.

### Fixed - members of a busy group were disconnected

A room hands its messages to each of its receivers through a ring, and a
receiver that falls further behind than the ring holds is disconnected
with 1008: its browser reconnects, and what the room sent in between is
lost to it. The ring held 8 messages. A receiver takes one message at a
time and writes it to its connection before it takes the next, so 8 was
soon passed while it wrote a picture, or when the members of a group sent
at the same moment. On a machine built like the production host (one
virtual CPU without AES instructions, nginx with TLS in front, clients
40 ms away):

- the 20 members of a group sending a message at the same moment: 19 were
  disconnected;
- 380 connections under the expected load (10 groups of 20 and 90
  one-to-one rooms, text every 5 seconds, pictures of 2 MiB): 14 were
  disconnected, and 26 more when their group closed with its creator;
- 19 full groups, with pictures sent two at a time: 166 were disconnected
  and 14 more with their groups;
- groups in which 3 members stopped reading: besides those 3, 17 members
  who were reading were disconnected.

The ring now holds 64 messages, and in the same tests the only
connections closed were those of the members who had stopped reading,
when their writes timed out. 16 was not enough for the members of a group
sending at the same moment, and 32 not for the full groups, in which a
receiver fell up to 42 messages behind.

The memory bound does not change. A message stays counted in the broadcast
budgets until the last receiver has written it and leaves them then,
whatever the length of the ring; an empty slot costs 32 bytes, about 1 MiB
for 500 rooms of 64.

### Fixed - closing handshake, handshake checks and unfinished messages in the WebSocket transport

An audit of the new transport against RFC 6455, with the Autobahn test
suite and a fuzzing harness, found these, now fixed:

- **No closing handshake.** The relay never answered a client's Close frame
  and never sent one of its own with a status code: it dropped the TCP
  connection, and the page saw 1006 (abnormal closure). This was the case
  before the new transport as well. The relay now answers a Close frame
  with the client's code, and when it ends a connection itself it sends a
  Close frame with a code that says why: 1001 when the room is gone or has
  expired, or the connection reached its age limit; 1002 for a frame that
  breaks the protocol; 1007 for text that is not UTF-8; 1008 for rate
  limits, invalid relay messages and a message not finished in time; 1009
  for a message that is too large or made of too many frames; 1011 for an
  internal error; 1013 when the broadcast budget stayed full. It then
  waits up to 5 seconds for the client's answer, closes its side of the TCP
  connection first, as section 7.1.1 asks of a server, and reads at most
  64 KiB more until the client closes its side. Browsers report a clean
  close with the relay's code. The page does not look at the code, so
  reconnecting works as before.
- **Unfinished messages were outside every budget, and pings kept them
  alive.** Messages below 64 KiB were not counted at all: a peer that
  started one in a frame that was not final and never finished it held up
  to 64 KiB of the relay's memory. The idle limit of 90 seconds started
  again with every frame, so a ping between two fragments let such a
  message, and any large one, live for the 30 minutes a connection may
  last. Now every message above 4 KiB takes its share of the inbound budget
  before its body is read, messages below 64 KiB from a class of their own
  (16 MiB in all, 4 MiB for one address) so that pictures cannot starve
  them; the allocation for a message grows with what arrives, from 4 KiB,
  instead of starting at the length a frame announces up to 64 KiB; and a
  message must be complete within 90 seconds of its first frame, whatever
  comes in between. A message of more than 1024 frames is refused: none of
  the fragments reached the frame rate limit.
- **Handshake.** `Sec-WebSocket-Key` must be one value, the Base64 encoding
  of 16 bytes; the request must be HTTP/1.1 and carry `Host`; an
  unsupported version is answered with 426 and `Sec-WebSocket-Version: 13`.
  The subprotocol is named in the answer only if the client offered it. The
  relay refuses an upgrade without `pinchat.v1` before answering, so for
  the relay this last point changes nothing.
- **Frames.** A length must be given in its shortest form. A Close frame
  with a one-byte payload, a status code that may not be sent, or a reason
  that is not UTF-8 is refused. Nothing is sent after a Close frame. Text
  is checked for UTF-8 as it arrives and refused at the first byte that
  cannot belong to valid text, not once the whole message is in.

The two loops of a connection, reading and writing, now run in the
connection's own task instead of two more, one task per connection instead
of three. A panic in either loop is caught, as it was when they were tasks
of their own, and the connection is detached from its room.

`tests/autobahn/` is an echo server around the transport for the Autobahn
suite, `fuzz/` a cargo-fuzz harness with four targets (raw bytes, a
reference model of RFC 6455, connections sharing the budget, the writer and
the closing handshake). Neither is part of the relay build.

axum's `ws` feature is off and the WebSocket library is a test dependency
only, the independent client the tests talk through. `hyper`, `hyper-util`,
`sha1`, `socket2` and `libc`, all of them already in the dependency tree,
are named directly.

### Fixed - the pages on a phone

The chat page was wider than a phone screen: its text field counted with a
width of its own towards the narrowest the page could be, so at 360 pixels
the whole column was 391 wide and the send button, the right edge of every
message and half of the header were cut off. The header wrapped into five
rows and took about 300 of 740 pixels. The cookie notice was centred with a
transform that left it half the screen to lay itself out in, and sat as a
tall box over the message field.

On a narrow screen the chat page now fits the width. The header is two rows,
the room with its actions and a row of status chips that scrolls sideways,
about 90 pixels in all, and the strip that repeated the same information is
hidden. The composer has a 16 pixel text field, so iOS no longer zooms the
page when it takes focus, and controls of at least 44 pixels; the keyboard
hints are hidden. The emoji picker opens as wide as the screen. The identity
check is the whole screen, with its buttons at the bottom and the confirming
answer first. The cookie notice is a bar along the bottom edge, and on the
chat page a row of its own under the composer, so that it covers nothing
until it is dismissed. The warnings
shown above the composer (key not verified, identities not verified, group
ended) keep their text and lose about a third of their height. The page
height follows the browser's address bar (`100dvh`).

The chat column was a grid whose flexible row went to whichever child came
third. That held only while exactly four of them were visible: with an
error banner showing, the conversation shrank to its content and the
composer took the free height. It is a column now, at every width, and the
conversation takes what the rest leaves.

The home page puts its brand and its links on two rows and shows the two
room types with their notes under their names. The login page keeps a
margin around its field and button. Navigation links, buttons and the
"Reconnect" link are large enough to touch.

Between a phone and a wide window (641 to 1100 pixels) the chat header is
two rows on purpose; it used to wrap unevenly, touch the top edge and break
the invite button's label over two lines. The title is aligned with the
logo instead of centred over its subtitle. Nothing else changes in a wide
window.

`tests/layout-browser/run.js` measures all of this in a headless Chromium at
320, 360 and 414 pixels. On the v0.9.0 pages it reports ten failures at 360.

### Added - a group member's whole key fingerprint, without a pointer

In a group room the members are told apart by the fingerprint of their
signature key. The names carry its first twenty digits; the whole one was
only in a tooltip, which a touch screen cannot show, while the notice told
people to hover a name to see it. A "Fingerprints" button in the header, and
a tap on any sender's name or on a member in the sidebar, now open a panel
that lists this device and every other member with the complete SHA-256
fingerprint, in sixteen groups of four digits. The list is built from the
validated MLS roster only. The notice says where to find it.

### Fixed - the emoji picker cut its last column, and its tabs their names

Eight fixed columns did not fit beside the scrollbar, so the last one was
cut off and the grid scrolled sideways, on every screen. The grid now takes
as many columns as fit. The category tabs show their whole names instead of
the first four letters.

### Fixed - received messages showed "NaN:NaN" as their time

The relay puts no timestamp on what it relays, and the client read one
anyway, so every message and image received in a one-to-one room carried an
invalid date. A received message is now stamped with the time it arrived.

### Changed - Terms and Privacy Policy say what the code and the server do

The Terms no longer say that no identifier is requested or stored: no name,
email address or phone number is asked for, and the temporary technical
identifiers the Service does process are named, with a pointer to the
Privacy Policy. "The Operator cannot read your messages" became "the server
does not hold the keys", followed by the limits of that: the code is served
by the Service itself, the integrity extension narrows that risk and does
not attest the page in Chromium, an unverified security code leaves a
conversation unauthenticated, groups have no such code. Closing one room is
not possible at present, so the text says that ending a room may mean
restarting the Service. Continued use is not treated as agreement where the
law requires more. Italian and English are named as the languages accepted
at the published addresses.

The Privacy Policy lists what it left out: the identifier given to each
connection, the keyed hash of the address kept next to an open connection,
the contents of the tab's storage, what the CSRF cookie covers, how group
rooms differ, when a group room closes.

Statements about logs and disk now separate the application from what is
under it. The application keeps no access log; apart from start-up notices
about its own configuration it writes only error messages, worded without
addresses or identifiers. The reverse proxy is configured not to write
access or error logs. The server has swap space, which the container is
denied (below) and other software on the machine is not.

### Changed - the legal notes in the operator file state what is open

The notes on the legal classification of the Service, NIS2, the Digital
Services Act, cooperation with authorities, case law and legal risks are
rewritten in `operator.example.json`. Each keeps apart what the source code
shows, what the operator declares about a deployment, what is
interpretation, and what is undecided. None of them says any longer that a
duty does not apply, that the Service is an "important entity", or that a
registration is under way.

### Changed - the home page promises what the rest of the site does

"No metadata", "no personal data", "no server access to your conversations",
"only you and your contacts can read the messages" and "messages are never
stored on disk" are gone. The page says that the browser encrypts and the
server relays without holding the keys, names what the server does see while
a connection lasts, and says that the application writes no message to disk.
The label above the title reads "Real-time relay" where it read "Zero
persistence".

### Changed - the container gets no swap

`docker-compose.yml` sets a memory ceiling of 512 MB with `memswap_limit`
equal to it, so the relay's memory is not written to the host's swap device.
A deployment that needs more memory raises both values together. What the
ceiling has to cover is in SECURITY.md under "Relay Memory": with the
default 1000 rooms, all of them full groups and every kind of load at once,
the relay peaked at about 500 MB, which is at the ceiling; with 250 such
rooms it peaked at 212 MB.

## [2026-11-19] - v0.9.0

The manifest is at sequence 55 and both extensions move to 1.5.0 with their
pin on v0.9.0 and their floor raised to 55. An installed build that pins an
earlier release reports a mismatch on the chat page and the home page until
it is replaced. Extension 1.4.0 was packaged against v0.8.6 and never
published; 1.5.0 carries everything listed for it below.

Upgrade notes for operators: a `TRUSTED_PROXIES` entry that is neither an
address nor a CIDR range now stops the server at startup, and a rate limit
window that would keep a hashed address longer than 15 minutes is shortened
with a warning (`LOGIN_PERIOD_SECS` to 725 for the default burst of 5).
Check the configuration with a dry run before deploying.

### Changed - markup that arrives with a page can no longer drive the client

In Chromium no extension can check the HTML of a page before it is parsed.
The client's framework read directives from that HTML, so a server could add
one element with a binding attribute, and no script, and have the signed
framework put a value held by the application (decrypted messages included)
into the URL of a request. Reproduced against v0.8.6 with five different
placements of such an element; all five moved application state.

The chat page and the home page now carry no application markup. It lives in
signed scripts under `static/js/templates/`. The framework file carries a
guard after the vendored build: it gives the framework a directive prefix
drawn at random on every load and known only to that script, mounts the
signed templates under that prefix, starts the framework once the document
has been parsed, and removes everything in the page body that was not
mounted. With the same five placements nothing is evaluated, whatever order
or attributes the script elements arrive with. What markup can do without
the framework is unchanged and described in `extensions/README.md`.

### Added - images are sent without their metadata

A photo carries where and when it was taken, the device, sometimes a
thumbnail of the uncropped original. End-to-end encryption hid that from the
server and delivered it to the recipient intact. Images are now cleaned
before they are previewed or encrypted: Exif, XMP, IPTC, comments, text
chunks and anything that follows the end of the image are removed from JPEG,
PNG, GIF and WebP files. The picture itself is copied byte for byte, so
quality and animation do not change; colour profiles are kept, and so is the
orientation, which is written into a new block that holds nothing else. A
file whose structure cannot be followed to the end of the image is not sent.
The type put on the wire is the one the content has, not the one the file
name claims.

### Fixed - a relay could raise the image size limit without bound

The client took the image size limit from the relay as announced. That limit
is also the largest decrypted image it accepts from a peer. It is now used
only inside the range a relay may configure, 1 KiB to 2 MiB.

### Changed - the extension reports one state per page, and says what it is based on

The verifier kept a single state for the whole browser: the result of one
tab coloured every badge, and with no site tab open the state became
"verified" on the manifest signature alone. Each tab now has a record for
the document it shows, and the state is one of verified, partially verified,
failed, unverifiable or checking, defined in one file (`verdict.js`) with
every finding and its class. What another extension adds to a page is listed
and never changes the state, so a password manager no longer raises a
tampering warning. `extensions/README.md` describes every state and has a
per-browser table of attacks.

### Added - Firefox checks the page itself before it is parsed

The page HTML used to be checked through a second request, which a server
can answer differently from the navigation. In Firefox the background script
now holds the body of every document navigation on the site, compares its
hash with the signed one, and releases those bytes or a block page that
contains nothing the server sent. "Verified" is reachable only through this
check. The update asks for the `webRequest` permissions it needs. What is
released is always delivered as HTML in UTF-8, and an answer with an error
status (a room that no longer exists, a rate limit, a gateway error) is
reported as an error answer, not as a mismatch.

Chromium gives a Manifest V3 extension no way to hold a response body. There
the best state is "partially verified": only signed scripts can run, the
page itself is not attested. The README states what that leaves open,
including that markup interpreted by the client-side framework can move
application data to the server without any script.

### Added - redirects that would carry an invite key off the site are refused

An invite link carries its key in the URL fragment, and browsers carry the
fragment across HTTP redirects, to another origin too. With the extension
installed, a document navigation on the site whose address carries a
fragment may only be redirected to the site. One without a fragment may also
be redirected to the project's release page or to the two extension stores,
which is where the "Add to Chrome" and "Add to Firefox" buttons lead. This
raises the minimum Chromium version to 128.

### Fixed - other ports of the host, stylesheet links, service workers

`https://pinchat.io:<port>` is another origin that the packaged policy did
not cover while the extension still treated it as the site; such a page can
now run no script and shows a warning. A stylesheet linked with
`rel="stylesheet nofollow"` was never looked at. A service worker registered
while the extension was absent answered navigations without the packaged
policy; such a document is now stopped, the worker removed and the page
reloaded. `Link` and `Refresh` response headers are removed from documents.

### Fixed - a relay worker could freeze, and a 1:1 reconnect could not resume

The replay cache entry of a group room stayed locked across room teardown. A
creator with 63 unacknowledged controls froze the worker on the next one,
along with every room on the same shard, until the process was restarted.
Separately, the upgrade gate answered 404 for any full room before looking at
the resume claim, and a one-to-one room with both peers present is always
full: no reconnect there could resume, so the peer came back as a new
identity with a new handshake and a new SAS check.

### Fixed - rate limits refill as documented and stop at the right callers

"100 requests per 10 minutes" behaved as 100 requests and then one every 10
minutes, so a client that spent its burst once stayed locked out for hours.
Quotas now refill the whole burst evenly over the window. Room and token
requests are counted only after the session check, and WebSocket upgrades
only when they carry a valid token, so someone without the site password
cannot use up the budget of the users it shares an address with. Hashed
addresses are deleted once their bucket is full again; windows that would
keep one longer than the 15 minutes of the privacy policy are shortened at
startup with a warning, and `LOGIN_PERIOD_SECS` defaults to 720 for that
reason.

Every `X-Forwarded-For` line is read, IPv4-mapped addresses are treated as
IPv4, and a `TRUSTED_PROXIES` entry that is neither an address nor a CIDR
range is refused at startup instead of silently matching nothing. Check the
value with a dry run before deploying.

### Fixed - logins could starve the relay, and following a link logged users out

Password verification ran Argon2id on the async workers; it now runs on the
blocking pool behind a two-slot semaphore. `GET /login` deleted the session
cookie on every request, so a link to the site from elsewhere logged the
user out; the cookie is now cleared only when the request carried one.

### Fixed - a peer that stopped reading held relay state, and bursts evicted honest members

Every WebSocket write has a 30 second deadline. The rule that evicts a group
member with 64 unacknowledged controls now applies only to a backlog older
than five seconds; 192 is still evicted at once.

### Changed - one address can no longer fill the relay's broadcast budget

A frame sent into a room stays counted against the room (4 MiB) and against
the whole relay (64 MiB) until every receiver has taken it. A sender paired
with receivers that do not read keeps its frames counted for as long as the
write deadline allows, and sixteen such rooms opened from one address filled
the global budget: no other room could relay until they were evicted, and
they could come straight back. The clients behind one address may now hold a
quarter of the global budget at a time, messages, images and MLS envelopes
together. Reconnecting does not give an address a fresh share while its
earlier frames are still in flight.

For this the relay keeps the keyed hash of the address next to each open
connection, in memory, and deletes it when the last connection from that
address closes, or within one cleanup interval if frames were still in
flight then. The address in the clear was already held for the life of the
connection.

### Changed - dependencies and CI

rustls 0.23.46 and rustls-webpki 0.103.17 clear the advisories that kept the
weekly audit job red. The CSP coverage check in CI had been skipping every
rule and compares hashes again.

## [2026-09-11] - v0.8.6

### Fixed - the gap between the two warning paragraphs never rendered

The second paragraph of the "Experimental software" box carried its spacing
in an inline `style` attribute. The page's own Content Security Policy allows
styles only from the origin, so the attribute was blocked, and because the
stylesheet resets every margin to zero the two paragraphs sat flush against
each other. The rule now lives in the stylesheet as `.info-box.warning p + p`
and the spacing appears for the first time. It was the last inline style
attribute in the five pages; there are now none.

Changing the stylesheet changes the `integrity` attribute that every page
carries for it, so all five pages were re-signed. The manifest is at sequence
54 and both extensions move to 1.3.8 with their pin on v0.8.6 and their floor
raised to 54. An installed 1.3.7 verifies against v0.8.5 at sequence 53 and
will report a mismatch until it is replaced.

## [2026-09-11] - v0.8.5

### Added - no mandatory-retention mode is a recorded design decision

`docs/design-decisions.md` collects standing decisions about what PinChat is
and is not, starting with the one that constrains everything about logging:
the service keeps no persistent record of who connected, when, from where or
with whom, beyond the state a live room needs, and logging, retention or
per-user identity will not be introduced to make a deployment publicly
available. If applicable law ever required that, the deployment stays private
and access-restricted instead. The entry is deliberately a refusal rather than
a mitigation, it rules out per-user accounts as well as logs because an
identity-based gate produces exactly the record being excluded, and it states
plainly that a running room does hold server-side state so the claim is not
mistaken for statelessness. Section 2 of the log policy now points at it and
the entry points back at section 3.6, which records that no such retention
duty has been identified in the first place. The homepage carries a short
version of the same statement next to "What the server sees".

### Fixed - the homepage described the wrong Short Authentication String

The identity verification card announced 8 emoji derived from both parties'
identity keys. That was the v1 layout and the v2 derivation. Since v3 the code
is 96 bits rendered as 16 emoji, and it binds the live handshake keys of the
session in addition to the identity pair, which is what closed the offline
grinding weakness that audit finding H1 described. The chat page already said
16; only the homepage was stale.

### Changed - error output no longer names the room it happened in

Three `tracing::error!` sites in the WebSocket handler interpolated the room
identifier. Strict privacy mode filters at error level, so those lines were
emitted, and the container writes stdout to disk, which made them a record of
which room was live at which time. They now report the failure alone. The
error value is still printed: `MlsControlAppendError` is a fieldless enum, so
its `Debug` output is the variant name and nothing else.

### Fixed - the extension CSP rule missed URLs carrying a fragment

Chrome matches a declarativeNetRequest `regexFilter` against the whole URL,
fragment included. The generated page rule ended in an optional query string
only, so `/static/index.html#features` did not match its own rule and fell
through to the catch-all `script-src 'none'`, blocking every script on the
page. The chat page was never affected because it always carries `?room=`.
The tail now accepts a query, a fragment, or both. The reverse proxy carries
a temporary redirect that works around this for 1.3.6 and earlier; it can be
removed once installs have moved to 1.3.7.

### Fixed - 1:1 reconnection and image relay limits

A reconnect that resumes the same relay identity now preserves the existing
Double Ratchet and SAS decision. Previously only the reconnecting participant
restarted the handshake while the peer ignored it, leaving the chat stuck.
Fresh admission still establishes new keys for the new sender identity.

The image payload limit now accounts for both Base64 encoding layers and the
encrypted JSON envelopes. Images up to the configured raw size (including
the default 300 KiB and maximum 2 MiB) fit the relay budget. Oversized text
or image payloads produce an explicit error instead of being silently dropped.

The chat page and its script changed, so the site manifest was re-signed
at sequence 52 and the preventive CSP rules shipped inside both extensions
now list the new `app.js` hash. An installed 1.3.6 still enforces the
previous hash list and would block the updated script. This release closes
that gap: the homepage changed too, the manifest is signed at sequence 53,
and both extensions move to 1.3.7 with their manifest pin on v0.8.5 and
their sequence floor raised to 53 in the same commit. An installed 1.3.6
verifies against the manifest at v0.8.4, which is sequence 51, so it will
report a mismatch on the updated pages until it is replaced by 1.3.7.

### Changed - extension 1.3.6 declares that it collects no data

addons.mozilla.org rejected the 1.3.4 upload: since November 2025 a Firefox
manifest must carry `data_collection_permissions`. It now declares
`required: ["none"]`, which is what the extension does. The warning overlay
no longer puts any dynamic value through `innerHTML` (the stylesheet URL and
the description go in through DOM properties), so Mozilla's linter reports
no errors and no code warnings. Both extensions move to 1.3.6 with the same
manifest pin (v0.8.4, sequence 51); no site file changed, so nothing was
re-signed.

## [2026-09-08] - v0.8.4

### Added - the homepage presents the integrity verifier

A section between the features and the notes explains why a browser-based
E2EE chat needs an independent check on the code it is served, and offers
the PinChat Integrity Verifier for Chrome and Firefox. The store buttons go
through `/ext/chrome` and `/ext/firefox`, redirects kept in the reverse
proxy rather than in the signed pages, so a store URL can change without a
release; until the listings are live they lead to the GitHub release page,
where the packages and their digests are. The top bar gains an
"Extension" link.

## [2026-09-08] - v0.8.3

### Fixed - the invite callout sat beside the button instead of under it

Inside a wrapping flex container the header's width is computed as if
nothing wrapped, so the v0.8.2 callout landed next to "Copy invite link"
with its arrow pointing at nothing. It is now a floating popover anchored
under the buttons, arrow on the button, tooltip-styled, shorter, and
dismissible with a click; the header row keeps its layout on every width.

## [2026-09-08] - v0.8.2

### Changed - the page says why the address bar is not the invite

The encryption key lives in the URL fragment and is moved out of the address
bar on page load (screen sharing, history and extensions all see that bar),
so a URL copied from there opens nothing, and nothing on the page said so.
The button now reads "Copy invite link" and explains that in its tooltip,
the welcome text and the waiting banner say to use it and why, and a visitor
who lands on a keyless link is told what happened and what to ask for. On
browsers with the Web Share API (mostly mobile, where the browser's own
share sheet would send the bare URL) a "Share" button hands the complete link
to the share sheet instead. While the user is alone in a fresh room, a
callout under the header points at the button and says to invite people from
there; it disappears once the invite has been copied or shared, or when
someone joins.

## [2026-09-08] - v0.8.1

### Changed - group rooms can be created from the homepage

v0.8.0 shipped the group protocol behind `GROUP_CHAT_ENABLED` but left the
homepage's Group option greyed out with a note that predates the MLS work.
The option is now live: it binds the real room type, shows a members slider
(2 to 20, the range the server clamps to) and says plainly what a group room
is, that anyone with the link can join, that members are told apart by key
fingerprint rather than a security code, and that the creator's tab must
stay open. On a server with the flag off, creating a group room reports
"Group rooms are not enabled on this server" instead of a generic error.
Static files changed, so the manifest is re-signed at sequence 48 and the
extensions move to 1.3.1 pinned at this tag.

## [2026-09-08] - v0.8.0

Group chat lands on the main line, disabled by default. The signed manifest
moves to sequence 47 and now covers all 51 served files (the MLS bundle
included); the extensions ship as 1.3.0 pinned at this tag, with the
sequence floor raised to 47.

### Upgrade notes

Three settings can stop the new server from starting, on purpose, and each
message names the fix. `MAX_IMAGE_SIZE` has a hard maximum of 2MB (a 2MB
image grows to about 2.8MB once encrypted and framed, under the relay's 4MB
per-room ceiling; larger values used to be accepted at startup and rejected
on the wire). `FORCE_HTTP=true` outside development needs a non-empty
`TRUSTED_PROXIES`. And `docker-compose.yml` now pins the compose network, so
the first `docker compose up` on an existing deployment must be preceded by
`docker compose down`. Build first, then dry-run the new image against the
real `.env` before switching:

```bash
docker compose build
timeout 8 docker compose run --rm --no-deps -T pinchat   # must print "Starting HTTP server"
docker compose down && docker compose up -d
```

Rooms of up to 20 members use an MLS (RFC 9420, ciphersuite 0x0002) group
implemented from scratch and validated against the IETF test vectors. The
room creator at leaf 0 is the only committer; every Commit and Welcome is
signature-verified before any state changes; per-epoch secret trees give
forward secrecy and periodic re-keying gives post-compromise security. The
flag defaults to false, so nothing changes for an existing deployment until
an operator turns it on. The server refuses group rooms with 404 while it is
off, so a disabled feature is not described to callers.

The group branch had been cut before v0.5.0. Merging main into it recovered
everything since, and in particular the SAS quarantine gate, which the branch
did not have: 1:1 ciphertext was being decrypted and shown before the user had
made a SAS decision. In the other direction the branch brings main a
ReplayCache with O(1) amortized expiry and eviction, replacing the per-message
sort of the full anti-replay set that the September audit had flagged, plus
CSRF verification on /api/rooms.

### Changed - a relay-reported departure is challenged before anyone is removed

`userleft` comes from the relay and is unauthenticated, yet the creator used
to commit an MLS Remove on it directly, so a malicious relay could evict any
live member permanently with one forged frame (issue #1). The creator now
sends the reported member a liveness ping as an MLS application message and
removes only if no authenticated reply, or any other authenticated message
from that leaf, arrives within a 20-second grace window. Only the creator may
ask and only the addressed leaf answers; the ping is never shown as a chat
message. A relay can still suppress the reply for the whole window, which is
indistinguishable from a real departure and is the residual with an untrusted
relay, but it can no longer land a permanent eviction in one move, and the
creator is told when a "departed" member answers. Deferred removals and every
existing Remove code path are unchanged; the challenge sits in front of them.

### Changed - the creator is warned before losing the group

The creator's group state lives only in its open tab; a reload mints a new
group that existing members and the pinned invite reject, after which nobody
can join or be removed. The page now installs a `beforeunload` prompt for a
creator with members and says so when the group is established. Surviving a
reload for real would mean persisting epoch secrets and the creator's
signature key, which is a product decision this release does not make.

### Changed - one image allowlist

The group branch's picker accepted image/avif from a local set while main's
crypto layer enforces an audited PNG/JPEG/GIF/WebP allowlist on both encrypt
and decrypt. app.js now consults that single list everywhere, so AVIF is no
longer offered; adding it back is a deliberate change to the audited list.

### Documentation

README describes group chat and its two structural limits instead of stating
it is disabled. The Privacy Policy discloses the MLS control traffic the relay
sees in group rooms: public keys, signatures, membership size and changes,
never content. The MLS module README records the reload guard and the
liveness challenge under known gaps.

### Changed - the server refuses a proxy setup that cannot see clients

Outside `PRIVACY_MODE=development`, `FORCE_HTTP=true` now requires a non-empty
`TRUSTED_PROXIES` as well as `FORCE_SECURE_COOKIES=true`, and the process
exits at startup naming the missing one. With the proxy untrusted every
visitor was seen as the proxy's own address and shared one rate-limit bucket,
so a single client could lock everyone out of room creation; that state used
to be silent. `docker-compose.yml` pins the compose network so the gateway the
proxy connects from is always `172.18.0.1`, the value `.env.example` now
documents for the bundled setup.

### Changed - a reloaded group creator ends the group instead of splitting it

The creator's group state lives only in its page. A creator start that already
sees group pins on its invite fragment (a fresh creator has none) is a reload,
and it no longer mints a second group behind the same link, which left the
shared link rejecting new joiners while the members could not read the
creator. The composer locks, the page says the group has ended and offers a
new room.

### Added - group rooms say that identities are not verified

Groups have no security-code ceremony: admission is the link plus
authenticated leaf keys, and members are told apart by key fingerprint. The
chat page now says so in a dismissible notice once the group is established,
so the padlock badges never imply a check that did not happen.

### Added - one command from signature to green CI

`extensions/finish-release.sh <tag> <extension-version>` sets `GITHUB_TAG` and
`MIN_KNOWN_SEQUENCE` in both extensions, the manifest versions, the release-pin
test and the README from the freshly signed manifest, then runs verify-sri,
the Node suite, the typographic scan, fmt, clippy, the Rust tests and cargo
audit, and prints the commit, merge, tag and package commands. The signature
with the offline key is the only step left by hand.

## [2026-09-08] - v0.7.5

Browser-extension only. No server, client or protocol change, and no re-sign:
nothing under `static/` moved, so the signed manifest stays at sequence 46 and
the extension floor stays 46. `rules.json` ships inside the extension, so the
extension version goes to 1.2.7 and `GITHUB_TAG` to v0.7.5.

### Fixed - three scripts on the chat page were blocked by the extension's own CSP

The preventive CSP pins a per-page set of script hashes and deliberately omits
`'self'`, so anything not pinned is blocked. The list of scripts each page
loads was maintained by hand in `generate-csp-rules.js` and had drifted:
`chat.html` loads thirteen scripts, the list named ten. `theme.js`, `pow.js`
and `nicknames.js` were all in the signed manifest, so a hash existed for
each, but none was pinned.

The consequence was not cosmetic. `generateNickname()` is defined only in
`nicknames.js`, and `app.js` calls it when the `connected` frame arrives, on
every connection. The extension whose purpose is to protect the chat page was
breaking it. The blast radius is bounded only because the extension is not
published to either store yet, so it affects whoever loads it unpacked; it
would have shipped with the first store release.

`generate-csp-rules.js` now reads each page and takes the script list from the
page itself, so the two cannot drift again and adding a `<script>` tag pins
its hash automatically.

### Changed - the generator proves the page before trusting it

Deriving a policy from a document is only safe while the document is itself
covered by the signed manifest; an unsigned edit that added a `<script>` would
otherwise widen the very policy meant to constrain it. `verify-sri.js` checks
every static file against the manifest, but relying on that would make the
generator's safety depend on another script having run first. `pageScripts()`
therefore verifies each page's own hash against the manifest before reading
it, and refuses off-origin or non-`/static/` script sources.

### Added - a coverage gate in CI

Comparing the rulesets against `buildRules()` only proved they were not stale.
It said nothing about whether the policy covered the page, which is the whole
property the rules exist to provide, and that is why this shipped green.
`verify-sri.js` now reads the ruleset that actually ships and asserts that
every script tag on every page has its hash in that page's `script-src`.
Against the previous `rules.json` it reports all three missing files for both
browsers and exits non-zero. The same assertion is added to Test 7 in
`tests/test-security.js`, so the main CI job catches it too and not only the
SRI workflow.

## [2026-09-08] - v0.7.4

Legal text only. No server, client, protocol or extension behaviour change;
the protocol version stays 1. The signed manifest moves to sequence 46
because the operator data and the cookie banner changed. Both extensions move
`MIN_KNOWN_SEQUENCE` to 46 and `GITHUB_TAG` to v0.7.4 in the same commit that
carries the sequence-46 manifest. Extension version goes to 1.2.6. No
JavaScript or CSS asset moved, so the inline SRI attributes and both
preventive CSP rulesets are unchanged from v0.7.3.

### Fixed - the hosting note no longer claims a commitment to Dutch law

The Privacy Policy said the Controller "relies on the provider's contractual
commitment that the infrastructure is hosted and operated from its facilities
in the Netherlands and subject to Dutch law". The provider's own published
documents point the other way. Their privacy policy states "This Privacy
Policy is governed by the applicable laws of UAE" with UAE courts; their
terms identify HOST SAILOR LIMITED, incorporated in the United Arab Emirates;
neither mentions a data-processing agreement, Article 28 or Standard
Contractual Clauses; and their transfer clause benchmarks against UAE law
rather than EU law. The sentence "This website is hosted and operated from
our facilities located in Netherlands" does appear in their privacy policy,
but it describes hostsailor.com itself rather than a customer's virtual
machine, and says nothing about Dutch law.

The RIPE registration shows the same split: the allocation 194.36.188.0/24 is
netname AE-SAILORHOST-20180920 declaring country NL, held by Host Sailor Ltd,
an LIR registered in the United Arab Emirates at the same Dubai address as
its terms. The data sits in the EEA while the entity administering it does
not, which is what keeps Chapter V open rather than closing it.

The note now states only what can be shown: where the machine is, who the
provider is, that the provider's own instruments are governed by UAE law,
that remote access from outside the EEA is possible, and that the arrangement
is therefore treated as a potential Chapter V transfer. It says that whether
an Article 28 agreement and an Article 46 mechanism exist is being verified,
and asserts no adequacy decision, derogation or safeguard until that is
settled. The opening claim that the accepted terms were "in accordance with
Article 28 GDPR" is reduced to what is known: standard terms that include
provisions on data processing.

### Changed - the NI-ICS classification is no longer categorical

The note declared "The Service is a number-independent interpersonal
communications service". An interpersonal communications service is one
normally provided for remuneration, and the Privacy Policy states the
Operator acts in a personal, non-commercial capacity with no advertising,
analytics or profiling, so the premise is not established. The note now
states the fact that carries the exemption, that no publicly assigned
numbering resources are used, makes the NI-ICS characterisation conditional,
and keeps the Article 11(2) point, which holds regardless of how the Service
describes itself.

### Fixed - the cookie banner named two of three cookies

The banner on all five pages said "(session, CSRF)" while the server sets
`pinchat_session`, `csrf_token` and `pc_pow`. The Privacy Policy has
documented all three since the August rewrite; only the banner was stale.

## [2026-09-08] - v0.7.3

Legal-text corrections plus browser-extension work. No server or protocol
change; the protocol version stays 1 and a v0.7.2 client interoperates with
this build. The signed manifest moves to sequence 45 because the Terms, the
operator data and the ASCII punctuation sweep touched seventeen static files.
Both extensions move `MIN_KNOWN_SEQUENCE` to 45 and `GITHUB_TAG` to v0.7.3 in
the same commit that carries the sequence-45 manifest, so a build cut from
this tag fetches a manifest it accepts. Extension version goes to 1.2.5.

### Fixed - abuse reports no longer ask for the room's encryption key

Section 5 of the Terms asked a reporter to send the "room URL". A room link
is `https://pinchat.io/c/<id>#key=<bootstrap key>`, and the fragment is the
key that decrypts the room. Browsers never send it to the Service, which is
the entire reason for putting it there, and then the Terms invited a user to
paste it into an email. Email is not encrypted, so a good-faith abuse report
would have disclosed the room key to the Operator, to the reporter's mail
provider and to every relay in between, in cleartext and at rest. The clause
now asks for the room identifier, or the link with everything from the `#`
onwards removed, and states why.

### Fixed - the retention claim in the Terms understated the design

Section 6 said "Rooms self-destruct when their configured time-to-live
elapses; messages cannot be recovered afterwards", which implies messages
exist somewhere until the room expires. They do not: ciphertext is held in
memory only long enough to relay it and is never written to disk, as the
Privacy Policy already stated. The Terms now say that, and confine the
time-to-live claim to room metadata, which is what actually expires.

### Changed - the DSA note no longer contradicts the Privacy Policy

`OPERATOR_DSA_NOTE` claimed exemption from Art. 15(2) transparency reporting
"as it qualifies as a micro or small enterprise", while the Privacy Policy
states the Operator is a natural person acting in a personal, non-commercial
capacity. A non-commercial natural person is not an enterprise, and the DSA
reaches information society services, meaning services normally provided for
remuneration, which a free personal project may well not be. The note no
longer asserts either the classification or the exemption: it states the
condition, says the question is undetermined, describes what would follow if
the DSA did apply, and notes that the contact points and the published terms
exist regardless.

The warranty disclaimer drops "merchantability" and "fitness for a particular
purpose", US formulas in a document governed by Italian law that already
cites Articles 1218 and 1229 of the Civil Code, in favour of a disclaimer of
availability, security, reliability, accuracy, non-infringement and
suitability.

### Changed - typographic punctuation replaced with ASCII across the tree

446 em dashes, en dashes, ellipsis glyphs and arrow glyphs became `-`, `...`
and `->`. Everything outside `static/` landed in the previous release cycle;
the remaining 148 are in this one, because they force a re-sign and doing
them separately would have cost a second signing cycle. Some are visible in
the interface: the `...` in "Connecting...", "Waiting for peer..." and the
composer placeholders, and the `-` placeholder in the room info rows.

### Added - the verifier survives an unreachable manifest host

The last manifest that cleared both the signature and the sequence gate is
now cached in extension storage and re-validated on every read. When
`raw.githubusercontent.com` cannot be reached the cached copy is used and the
popup shows **Valid (cached)** with the date it was stored, instead of the
extension dropping to an error state with no manifest at all.

This closes the cheapest attack available against the verifier: anyone able
to drop that one connection - a hostile network, a filtering proxy, a
state-level block, or a GitHub outage - could previously switch the whole
detection layer off by making a request fail, silently and with no trace on
the page. The packaged declarativeNetRequest CSP was never affected and kept
blocking unpinned scripts throughout; what the cache restores is the SRI and
file-hash detection layer. A bad signature or a sequence downgrade is still
never rescued by the cache: both fail closed.

### Changed - the extension no longer beacons when idle

The verification alarm used to fetch the manifest every
`CHECK_INTERVAL_MINUTES` regardless of whether a pinchat.io tab existed, and
each MV3 service-worker restart added another unconditional request. Every
install therefore reported itself to the manifest host, and to any observer
on the path, for the life of the profile. The alarm and the background-start
path are now gated on having something to verify, a navigation to pinchat.io
triggers a refresh so the manifest is fresh exactly when it matters, and two
live fetches are kept at least 60 seconds apart. The popup's "Verify Now"
and install/update still fetch unconditionally.

### Fixed - the content script can read verification status again

`GET_STATUS` was checked against the `popup` sender profile, which rejects
any sender carrying `sender.tab`. A content script always carries one, so the
pull path in `content.js` was dead and the page depended entirely on winning
a race with the background push. A third read-only `status` profile now
accepts both the popup and a content script running on pinchat.io.

### Added - reproducible store packaging

`extensions/package.sh` builds the Chrome and Firefox packages with
`git archive` from a committed tree and prints a SHA-256 for each. Only tracked
files are archived, so Chromium's locally generated `_metadata/` directory
cannot leak into a release, and `manifest.json` lands at the archive root as
both stores require. Before building it checks that the two browsers agree on
`GITHUB_TAG`, `MIN_KNOWN_SEQUENCE` and version, that the pinned tag exists, and
that its signed manifest is at or above the floor. Output goes to `dist/`,
which is gitignored.

### Changed - README trimmed to an entry point

The top-level README had grown to roughly 750 lines, most of it restating the
threat model, primitives, ratchet design and limitations already specified at
greater length in `SECURITY.md` and `PROTOCOL.md`. It is now about 340 lines
and keeps what belongs in a README: what the project is, the honest
capability matrix, quick start, the configuration reference, and pointers.
Nothing was dropped outright; the deep material now has a single home. The
extension README gains a packaging and release-order section.

### Changed - Chrome manifest floor corrected

`minimum_chrome_version` was 86, below the Chrome 88 floor for MV3
`background.service_worker`, and `"type": "module"` raises the real floor to
Chrome 92 while buying nothing, since `background.js` has no `import` or
`export`. The module type is dropped and the floor moves to 88. Firefox's
`strict_min_version` 113.0 was already correct: `declarativeNetRequest` and
response-header `modifyHeaders` both land in Firefox 113.

## [2026-08-27] - v0.7.2

Comment-only change to a signed asset. No behaviour change anywhere;
protocol version stays 1.

### Changed - legal.js header no longer misdescribes the manifest

The header comment in `static/js/legal.js` said `operator.json` was
intentionally outside the signed manifest. It has been listed there since
the manifest covered `/static/**`, and `verify-sri.js` checks the deployed
copy when present, so the comment now says that changing the file on the
server requires a re-sign like any other static asset. Because the script
is itself a signed asset, its hash moved: manifest sequence 44, inline SRI
in `terms.html` and `privacy.html` refreshed, extension CSP rules
regenerated, `MIN_KNOWN_SEQUENCE` 44 and `GITHUB_TAG` v0.7.2 in both
extensions, extension version 1.2.3.

## [2026-08-27] - v0.7.1

Legal-text release. No code change on the server or in the chat client;
the protocol version stays 1 and a v0.7.0 client interoperates with this
build. The signed manifest moves to sequence 43 because two static pages
and the deployment-specific `operator.json` changed.

### Changed - Terms of Service and Privacy Policy rewritten

Both pages were rewritten against the code rather than from memory, and
several statements the previous text made were corrected. Room lifetime
is 5 minutes to 24 hours, not 15 minutes; a room that everyone has left
is kept until its time-to-live elapses rather than being deleted on the
last disconnect; the rate limiter keeps a keyed hash of the client IP for
up to 15 minutes after the last request; the `pc_pow` cookie, the
ciphertext replay hashes, the browser-side theme and cookie-notice flags
and the WebSocket token stash are now disclosed. The beta access
password, its distribution and the correspondence it involves have their
own entries, with a legal basis and a retention period each. The hosting
provider is described as a company incorporated in the United Arab
Emirates operating from a data centre in the Netherlands, and the
arrangement is treated as a potential Chapter V transfer instead of
"no transfer applies". New sections cover how the encryption works in
brief, the optional integrity extension, the right to object, contesting
an enforcement decision, the source licence and the governing court.
The purposes table lists a separate legal-obligation row for legal
requests. The `operator.json` keys read by the templates changed
accordingly (`OPERATOR_HOSTING_NOTE`, `OPERATOR_LOG_RETENTION`,
`OPERATOR_LEGAL_CLASSIFICATION_NOTE`, `OPERATOR_JUDICIAL_COOPERATION_NOTE`,
`LAST_UPDATED`); `operator.example.json` follows and its comment no longer
claims the deployed file is outside the signed manifest.

### Changed - extension repointed at v0.7.1

`MIN_KNOWN_SEQUENCE` moves to 43 and `GITHUB_TAG` to v0.7.1 in both
extensions, in the same commit that carries the sequence-43 manifest, so
a build made from this tag fetches a manifest it accepts. Extension
version goes to 1.2.2 so installed copies pick up the new pins.

## [2026-08-25] - v0.7.0

Security release closing an external review of the 1:1 path. Eleven
findings, no wire-format change: the protocol version stays 1 and a v0.6.x
client interoperates with this build. Two server responses do change shape,
neither of them reachable from the shipped UI.

### Fixed - JWT replay window on the WebSocket upgrade

`verify_token` never set `Validation::leeway`, and jsonwebtoken defaults it
to 60 seconds, so a 30-second ws-token stayed signature-valid for a full
minute past `exp`. The single-use `jti` record was retained for a fixed TTL
measured from the moment of consumption, and the cleanup task runs on a 60s
tick, so the record could be evicted while the signature still verified. A
stolen token replayed inside that window could not add a third socket while
both peers were connected, because `add_participant` rejects the duplicate
connection id, but after a disconnect it took over the slot with the
original UUID and nickname. Leeway is now pinned to 0, and the `jti`
retention is derived from the token's own `exp` claim plus a margin covering
the cleanup interval, so the replay record is guaranteed to outlive every
instant at which the signature verifies.

### Fixed - room-state rejections no longer burn a valid token

The room existence, expiry and capacity checks ran in `handle_socket`,
after `consume_token`. A client that lost the race for the second slot, or
arrived at a room that had just expired, had its token consumed by a
rejection it did not cause and had to re-run Proof-of-Work to retry. The
read is hoisted ahead of the burn; `add_participant` remains authoritative
for capacity, so the residual race costs a token at most once per genuine
tie.

### Fixed - open redirect and handler panic in the login redirect

The redirect filter was `starts_with('/') && !starts_with("//")`, which
accepts `/\evil.example`. Per the WHATWG URL specification a relative
reference beginning `/\` enters the same "special authority ignore slashes"
state as `//`, so Chrome, Firefox and Safari resolve it to the
scheme-relative form and navigate off-origin. The same predicate now also
screens control characters, which closes a second defect in the same path:
both call sites converted the target with `.parse().unwrap()`, so a form
field carrying `%0d%0a` decoded to a bare CRLF, passed the filter, and
panicked the handler task.

### Fixed - peer-controlled values reaching sensitive sinks

Three inputs written by the remote peer were used without validation.

`decryptImage` returned the `mimeType` straight out of the decrypted
envelope, and it reached `new Blob(..., {type})` and `createObjectURL`. The
AEAD proves only that the peer wrote that string. A modified client could
declare `text/html` and produce a same-origin `blob:` document, or
`image/svg+xml`, which renders inside `<img>` and lets a peer paint content
imitating application chrome inside a message bubble. One allowlist is now
enforced on encrypt, on decrypt, and at the file picker.

The Double Ratchet destructured `pn`, `n` and `rc` from the header without
type checks. `setUint32` coerces through ToUint32 and `BigInt` accepts
numeric strings, and the two agree, so `n: "0"` verified against the peer's
genuine signature, matched the AAD, and decrypted. `this.Nr = messageNumber
+ 1` then evaluated to the string `"01"`, and since skipped-key ids are
built by interpolation, every later out-of-order message was dropped in
silence for the rest of the session. Only a hostile relay could deliver such
a header, since the server types the fields as `u32`, but the threat model
treats the relay as untrusted.

Code-block restoration in the message renderer used a string replacement,
and `String.prototype.replace` interprets `$&`, `` $` ``, `$'` and `$$`
inside one. HTML escaping does not touch `$`, so a message like `` `X$'` ``
spliced in the part of the subject following the match, duplicating and
reordering the rendered output. Not an XSS, since everything injected was
already escaped, but it let a sender control how their message rendered.

### Changed - SAS verification survives a peer departure

Membership frames are relay-controlled and unauthenticated, and `userleft`
destroyed the identity manager along with the SAS verdict. A hostile relay
could forge one `userleft` to erase an out-of-band verification and let the
next handshake come up as a first-time, skippable prompt. Departure now
behaves like reconnect: the identity is retained and the peer's key is
diffed on return. The result is stricter, not looser, since a different peer
arriving after a verification now forces re-verification with skipping
refused. A detected MITM still hard resets.

### Changed - group rooms refused, expired rooms answer 404

`create_room` accepted `room_type: group`. The variant deserialized and
`Room::new` preserved it while capping participants at two, but the client
only runs the handshake for `onetoone` and both encrypt and decrypt throw
without an initialised ratchet, so the room could not carry a message. It is
now refused with 400 ahead of the Proof-of-Work gate. The creation UI
already disabled the option, so nothing user-facing changes.

An expired room answered 410 while a missing or full one answered 404, which
told a caller holding a room id whether the room had ever existed. All three
states now share one response. No client code branched on 410.

### Fixed - protocol documentation drift

`PROTOCOL.md` still described the v1 DH-header signature, which shipped as
v2 back in v0.5.0. The canonical sequence, the per-message signing
behaviour, the `PREVIOUS_CHAIN_LENGTH` AAD field and the backlog were all
corrected. Two backlog items had partly shipped while still being listed as
deferred; F-03 is now marked partially shipped, with the part that was never
implemented spelled out.

### Changed - extension pins move to v0.7.0

The manifest re-signs to sequence 42, so both extensions move
`MIN_KNOWN_SEQUENCE` to 42 and `GITHUB_TAG` to `v0.7.0`, and the extension
version goes to 1.2.1. The floor is checked against the manifest fetched
from the pinned tag, so the two constants must move together: a build
carrying floor N pointing at a tag whose manifest is below N rejects every
manifest it can reach. The `v0.7.0` tag must be pushed before users update
or install the extension.

## [2026-08-06] - v0.6.1

### Changed - SAS gate hardening and dependency-free fuzzing

Further work on the 1:1 verification gate in `static/js/app.js`, with
`tests/test-chat-sas-gate.js` added as its regression suite. The fuzzing
harness drops its external dependency in favour of a self-contained
provider (`tests/fuzz/fuzzed-data-provider.js`), removing the bulk of
`package-lock.json`.

### Fixed - SRI gate rejected clean checkouts

`verify-sri.js` treated `/static/operator.json` like any other signed file.
That entry is deployment-specific and absent from a clean checkout, so CI
failed on a fresh clone. It is now verified when present and skipped when
not. README security disclosures were clarified in the same release.

## [2026-07-14] - v0.6.0

Breaking E2E handshake change. Wire-incompatible with v1; both endpoints must
run v2 (a v1 peer is refused fail-closed). The WebSocket subprotocol
(`pinchat.v1`) is unchanged - the relay stays a blind forwarder.

### Fixed - initial shared secret recomputable after key destruction (PFS)

The ECDH keypair that derived the initial shared secret S was handed to the
Double Ratchet by reference and stored as its `DHs`. `destroyEphemeralKeys()`
nulled only the ECDH manager's reference, so the ratchet still held the same
`CryptoKeyPair`; its private key retained `deriveBits`. `extractable:false`
blocked exfiltration but not use as an ECDH oracle, so a later client compromise
(XSS, malicious extension, compromised frontend) could recompute
`S = ECDH(DHs.privateKey, DHr)`, re-run the initial HKDF, rebuild the initial
chain keys, and decrypt captured initial-chain ciphertext - violating the stated
PFS guarantee. Both roles were affected; in a mostly-unidirectional conversation
the window stays open until the first DH rotation, exposing the whole initial
chain. Fix: two separate ephemeral keypairs - `handshakeKeyPair` derives S and is
destroyed, `ratchetKeyPair` becomes `DHs` and cannot reconstruct S. Regression
guard: `tests/test-pfs-key-separation.js` drives the real handshake in both
roles, uses the recorded peer handshake public key, asserts all ECDH-manager
references are cleared, and proves captured ciphertext is not recoverable.

### Changed - handshake envelope encrypts identity + signature (anti-correlation)

The long-term identity public key and the handshake signature now travel INSIDE
the AES-GCM envelope (encrypted under the bootstrap key), not in cleartext. A
passive relay no longer sees an identity key it could use to correlate a user
across rooms. The signature now covers a canonical transcript binding both
ephemeral public keys plus room/sender/timestamp/nonce, and is verified with a
temporary key before any peer state is committed (validate-before-mutate).
Both ECDH points are also imported into temporary `CryptoKey` objects before a
synchronous final commit of identity, keys, timestamp, and nonce. A validly
signed off-curve point therefore fails without leaving partial peer state.

### Changed - SAS v4 binds both ephemeral keys

The SAS transcript folds in both the handshake and ratchet public keys per side
(`BLOCK_x = handshakePub_x || ratchetPub_x`), with `pinchat-sas-v4` /
`SAS-display-v4` domain tags. Wire-incompatible with v3.

### Testing and release integrity

The SAS v4 KAT now uses fixed valid P-256 public points and pins the expected
96-bit output (`ddecf96d49efde6010c14fca`); the canonical handshake-v2
transcript also has a fixed SHA-256 vector. Adversarial tests cover mutations of
both ephemeral keys, signed off-curve points, malformed nonce/schema, v1
downgrade, and initiator/responder PFS recovery attempts.

Chrome and Firefox integrity verifiers are prepared for `v0.6.0`: both pin the
immutable release tag, require signed-manifest sequence 40, and use extension
version 1.1.0. The security suite checks these values stay aligned. The SRI CI
gate now also verifies the manifest's ECDSA signature and all 24 signed file
hashes, preventing an internally consistent HTML/SRI update from passing with a
stale release manifest.

## [2026-07-10] - v0.5.0

Backport of the 1:1 Double Ratchet hardening from the experimental group
branch onto the stable line, without the experimental group feature. Not
wire- or key-compatible with 0.4.x peers: both sides must run this build.

### Changed - DH header signature v1 to v2

The ECDSA signature over the ratchet header now binds the full semantic
header (`pn || n || rc`) instead of `rc` alone, so a relay cannot swap `pn`
or `n` while keeping a valid signature. The canonical tag bumped to
`"pinchat-drheader-v2"`. `PREVIOUS_CHAIN_LENGTH` (0x08) was added to the
message AAD in the same change.

### Fixed - chain keys derived from the retained root key

Initial and post-ratchet chain keys are now independent HKDF output rather
than a second expansion of the retained root key, so a state compromise can
no longer reconstruct prior messages in the current chain.

### Changed - SAS re-verify gate

While a changed peer identity awaits user confirmation, authenticated but
unverified plaintext is no longer rendered, for messages and images alike.

### Fixed - per-connection limiter state leaked on room teardown

`remove_room` now also drops the per-connection rate-limiter state, fixing a
leak across room churn when socket cleanup raced room removal.

## [2026-07-06] - v0.4.1

Maintenance release from an internal 1:1 chat review. No wire-format or
cryptographic behavior changes.

### Removed - vestigial ChainRatchet sliding window

The 16-entry pre-derived message-key window inside `ChainRatchet` was
dead code: it was only ever populated on the sending chain and cleared
by the very next `ratchet()` call, and the receive path never populated
it. Out-of-order tolerance is (and already was) handled entirely by the
Double Ratchet's skipped-key store. Removing the window drops 16 wasted
HMAC derivations per outgoing message. Key derivation is unchanged, so
mixed versions interoperate. The inline `ChainRatchet` copies in
`tests/test-chain-ratchet.js` and `tests/test-double-ratchet.js` were
synced, and the window-specific tests replaced with an out-of-order
derivation consistency check.

### Fixed - image send error path in `app.js`

In the `sendImage` catch block, `localImageUrl` was referenced outside
its declaring `try` scope; the resulting ReferenceError was swallowed
by the inner try/catch, so the intended `revokeObjectURL` never ran.
The blob URL is intentionally not revoked there (the composer preview
still owns it for retry); the broken call and misleading comment are
gone.

### Documentation - SAS v3 and handshake reality

`PROTOCOL.md`, `SECURITY.md`, and `README.md` disagreed on the SAS
construction (describing v1/PBKDF2, v2/72-bit, and PBKDF2 respectively)
while the code has shipped SAS v3 (HKDF-SHA256, 96 bits, 16 emoji,
transcript-bound) since v0.4.0. All three now describe v3, with v1/v2
retained as historical context. `PROTOCOL.md` also now documents the
actual symmetric `ecdh_public_key` handshake (the spec previously
described a fictional `ecdh_init`/`ecdh_response` pairing), the
mandatory `v`/`sig` fields on image headers, and the skipped-key store
instead of the removed sliding window.

`static/js/app.js`, `static/js/crypto.js`, `static/js/double-ratchet.js`
and `static/chat.html` changed, so `hashes.json.signed` regenerates and
re-signs (sequence bumped to 37). The extension manifest URL pin
(`GITHUB_TAG` in both `extensions/chrome/background.js` and
`extensions/firefox/background.js`) bumps from `v0.4.0` to `v0.4.1` and
`MIN_KNOWN_SEQUENCE` from 20 to 37. The `v0.4.1` git tag must be pushed
to GitHub BEFORE users update or install the extension, otherwise the
`/v0.4.1/hashes.json.signed` URL does not resolve and the extension
fails loud.

## [2026-06-24] - v0.4.0

Security release from an internal review. Two issues are fixed: a SAS
man-in-the-middle weakness (SAS v3) and a server-side denial of service
on the room page. The obsolete `test_sas.html` page is removed.

Wire protocol unchanged (still v1). The SAS code is still computed
locally on both sides, so this is a coordinated client change rather
than a wire-format break: mixed-version pairs during rollout will see
different emoji codes on each side until both endpoints update. SAS v3
is not interoperable with the v0.3.x SAS, and a mismatch surfaces as a
non-matching code (fail closed).

`static/js/ecdh.js` and `static/chat.html` changed, so `hashes.json.signed`
regenerates and re-signs (sequence bumped). The extension manifest URL
pin (`GITHUB_TAG` in both `extensions/chrome/background.js` and
`extensions/firefox/background.js`) bumps from `v0.3.1` to `v0.4.0`. The
`v0.4.0` git tag must be pushed to GitHub BEFORE users update or install
the extension, otherwise the `/v0.4.0/hashes.json.signed` URL does not
resolve and the extension fails loud.

### Security - SAS bound to the live session and widened to 96 bits (audit H1)

The v0.3.x SAS was `HKDF(sorted(IK_A, IK_B), roomId)` only. `roomId` is a
server-generated UUID known to the relay before the handshake and HKDF is
microseconds per evaluation, so a double man-in-the-middle relay could
mount an OFFLINE two-sided birthday search: present `IK_M1` to A and
`IK_M2` to B (both real keypairs that validly sign the substituted
ephemeral keys) and find a pair whose SAS codes collide. At 72 bits that
is about 2^36 work and fully precomputable over the 24h identity TTL, so
both users would see matching emoji and verify a man-in-the-middle.

SAS v3 closes this two ways:

- **Transcript binding.** The HKDF `info` now includes `SHA-256` of the
  sorted live ECDH ephemeral public keys. The honest party's ephemeral
  key is fresh per handshake and not attacker-controlled in advance, so
  the SAS can no longer be precomputed and now authenticates the actual
  session, not just the identity pair. Fails closed if the ephemeral keys
  are not available.
- **Width.** Output goes from 72 to 96 bits (16 emoji), lifting the
  residual online-only birthday bound to about 2^48, infeasible within a
  30-second handshake window.

The displayed code now changes per handshake. Trust continuity is carried
by identity-key persistence plus peer-identity-change detection, not by a
static SAS. UI copy and the `ecdh.js` inline SRI hash are updated to match.

### Security - room page denial of service (audit H2)

`room_page` held a DashMap read guard (`state.rooms.get`) alive across the
expired-room cleanup call to `state.remove_room`, which write-locks the
same shard via `rooms.remove`. On a sharded RwLock that self-deadlocks the
worker on any GET to an expired room page, hanging the task and holding the
shard read lock: a single-request denial of service. The handler now reads
the room fields into locals and drops the guard before `remove_room` runs.

### Removed

- `static/test_sas.html`: an obsolete PBKDF2-era test page that called
  removed APIs, shipped in the production image, and was not covered by
  the signed integrity manifest.

### Tests

- New regression tests for the room page deadlock (`src/handlers/http.rs`),
  driven under a hard timeout so a regression fails the test instead of
  hanging the suite.
- The SAS known-answer test is updated to v3 (`tests/test-kat.js`):
  byte-exact against an independent Node reference, Alice/Bob symmetry,
  transcript sensitivity, 16 emoji.

## [2026-05-13] - v0.3.1

Hotfix release for a v0.3.0 regression that broke the 1:1 ECDH
handshake asymmetrically. Wire protocol unchanged (still v1).
`static/js/ecdh.js` changed -> `hashes.json.signed` regenerates and
re-signs on commit; the extension manifest URL pin bumps from
`v0.3.0` to `v0.3.1`. Tag must be pushed to GitHub BEFORE users
update or install the extension.

### Fixed

- **1:1 handshake: initiator was aborting on Double Ratchet init.**
  The peer's ephemeral ECDH public key was imported via
  `crypto.subtle.importKey('raw', ..., extractable=false, ...)` in
  `ECDHKeyExchange.decryptPublicKey`. The v0.3.0 Double Ratchet
  initializer (`double-ratchet.js#initialize`) then calls
  `crypto.subtle.exportKey('raw', theirPublicKey)` to populate
  `DHrRaw` (the byte-level cache used for key-ID construction and
  ratchet-change detection). The export threw
  `DOMException: A parameter or an operation is not supported by
  the underlying object` and only the **initiator** branch hit
  that path - the responder leaves `DHr=null` to defer ratchet
  setup until the first received message. Result: one side
  rendered the SAS modal, the other aborted the handshake. The
  fix imports the peer public key with `extractable=true`. Public
  keys are not secret material so this does not weaken PFS; the
  asymmetry came from a WebCrypto quirk where `generateKey()`'s
  public half stays exportable regardless of the flag, while
  `importKey(..., extractable=false)` is genuinely non-exportable.

### Interop note

v0.3.0 and v0.3.1 are wire-compatible. Mixed-version pairs work
in both directions: a v0.3.0 responder pairs with a v0.3.1
initiator (and vice versa) without seeing the abort - the bug
was strictly client-local on the initiator side and depended on
which client tried to call `exportKey` on a non-extractable
imported key.

## [2026-05-12] - v0.3.0

SAS overhaul release. Wire protocol unchanged (still v1). The SAS code
is computed locally on both sides from material already on the wire
(identity public keys, room id) - so this is a coordinated client
change, not a wire-format break. Mixed-version chats during rollout
will see different emoji codes on each side until both endpoints
update; pre-v0.3.0 clients still produce the old SAS.

`static/js/ecdh.js` and `static/chat.html` changed -> `hashes.json.signed`
regenerates and re-signs on commit (post-commit hook). The extension
manifest URL pin bumps from `v0.2.6` to `v0.3.0` accordingly. Tag must
be pushed to GitHub BEFORE users update or install the extension -
the v0.3.0 extension will fail-loud (full-screen overlay) until the
`/v0.3.0/hashes.json.signed` URL resolves.

### Security - SAS v2 (audit-3 M-02, planned bundle items F-01 + F-04)

The SAS derivation is rewritten end-to-end. The third-pass audit
(M-02) correctly observed that PBKDF2 was the wrong tool: PBKDF2
stretches low-entropy passwords, but the SAS inputs are
uniformly-random P-256 identity public keys plus room context. HKDF
is the natural keyed-PRF construction for deriving display bytes
from high-entropy material with domain separation. The 100K
iterations were paying ~30-100 ms per derivation for no security
property.

**New construction** (`static/js/ecdh.js` `generateSAS`):
```
IKM   = sorted(IK_A_raw || IK_B_raw)        // 130 bytes for P-256
salt  = roomId || "pinchat-sas-v2"          // fixed for the room
info  = "SAS-display-v2"                    // HKDF expand context
bits  = 72                                  // 9 bytes, 12 emoji × 6 bits
```

Changes vs pre-v0.3.0:

- **PBKDF2-SHA256 -> HKDF-SHA256.** Semantically correct (keyed PRF
  for high-entropy material vs password stretcher for human secrets).
  Performance side-effect: SAS derivation drops from ~30-100 ms to
  ~µs. We do not advertise the timing as security - it isn't.
- **Salt no longer contains per-handshake material.** Pre-v0.3.0
  used `roomId || sorted_nonces || sorted_timestamps`. The nonces
  and timestamps were fresh per handshake, so the SAS changed every
  reconnect - even when both peers retained the same identity
  keypair via the IndexedDB persistence introduced in v0.2.0
  (intended fix for C-04). v2 makes the SAS a function of
  `(IK_A, IK_B, room_id)` only, so it is stable for the identity
  TTL. Users who verified the code once do not face a different
  code on the next handshake. This eliminates the "skip fatigue"
  failure mode where users were trained to bypass MITM detection.
- **48 bits -> 72 bits.** With HKDF the per-derivation cost is ~µs,
  so iteration count buys nothing against grinding. Output width is
  the only friction. 72 bits / 12 emoji puts a birthday-style SAS
  collision at hours-to-days on commodity GPU hardware (constrained
  by the ECDSA-keypair search rate, not the SHA throughput) - up
  from ~10 minutes at 48 bits.
- **8 emoji -> 12 emoji.** Rendered in the existing 4-column CSS grid
  as 3 rows of 4. No CSS change needed - the grid template already
  adapts. Mobile breakpoint at 400px uses 3 columns (4 rows).
- **`sasObject` shape changed.** Was
  `{ emoji, hex, bits: 48, iterations: 100000 }`; is now
  `{ emoji, hex, bits: 72, version: 2 }`. The `iterations` field
  is dropped (no iterations); `version: 2` lets the UI display
  the version if ever useful.

**New KAT** (`tests/test-kat.js` test 5) pins:
- byte-exact HKDF output against Node's `crypto.hkdfSync` reference;
- stability: two calls with the same identity keys + room id
  produce the same SAS (no per-handshake material);
- symmetry: Alice's view and Bob's view of `generateSAS` produce
  identical output regardless of which side initiated;
- shape: `{ bits: 72, version: 2 }`, exactly 12 emoji in the string.

### UI

- SAS modal subtitle in `static/chat.html` updated from "Compare
  these 8 emoji" to "Compare these 12 emoji".
- Info callout updated from "PBKDF2-SHA256 · 100k iterations · 48
  bits" to "HKDF-SHA256 · 72 bits · stable for this room and contact".
- The 4-column CSS grid was already in place from v0.2.x. 12 emoji
  fill it as 3 rows × 4 cols on desktop, 4 rows × 3 cols on mobile.

### Documentation

- `SECURITY.md` `SAS Generation` section split into "v2 (current)"
  and "v1 (pre-v0.3.0, retained for historical context)". The v2
  section spells out the construction, the four security properties,
  and the rationale for HKDF over PBKDF2 - directly addressing
  audit-3 M-02.
- `PROTOCOL.md` gains a "Backlog: wire-format items deferred to a
  future protocol bump" section. The original v0.3.0 plan bundled
  six items into a wire-format hard cut; five (F-03, F-06, F-08,
  F-09 plus the SAS) were either coordinated-only or defense-in-depth.
  v0.3.0 ships only the SAS. The remaining four are recorded with
  their proposed wire-format change and the threat each closes,
  ready to absorb at the next wire-format break.

### Interop note

Pre-v0.3.0 clients will continue to use PBKDF2-SHA256-100K with the
old per-handshake salt and 48-bit output. v0.3.0 clients use HKDF
with the new stable salt and 72-bit output. The two construction
paths produce different bytes, so a mixed-version chat will display
different emoji codes on each side. The recommended action for users
who see a mismatch during the transition is: update both clients.
After the upgrade, the SAS will stabilize and "verify once" becomes
honest.

This is a one-time UX cost during the v0.2.x -> v0.3.0 rollout and
is the price of fixing the recurring SAS-instability problem that
the audit (M-02) identified as the real driver of "users skip
verification" - itself a more serious security risk than the
transition blip.

## [2026-05-12] - v0.2.7

Third-pass audit follow-up. Wire protocol unchanged (still v1). No
`static/js/*` files changed, so the extension manifest does not need
regeneration and the in-tree `hashes.json.signed` stays valid - the
extension `GITHUB_TAG` pin remains `v0.2.6` (per the lifecycle rule
documented in the extension code: server-side releases that do not
ship a new extension keep using the previous pinned manifest).

### Security (hygiene)

- **CSRF token compare uses `subtle::ConstantTimeEq` (finding L-01).**
  The hand-rolled XOR-accumulator with an early length-mismatch return
  in `src/auth.rs` worked correctly - the HMAC tag length is fixed at
  64 hex chars for SHA-256 and the attacker-controlled token length is
  not a secret, so the practical impact was nil - but rolling our own
  primitive is a posture we shouldn't maintain. The verifier now uses
  the audited `subtle` crate (already present transitively in the
  dependency tree; promoted to a direct dependency). The Choice-based
  API short-circuits on length mismatch and otherwise runs in time
  independent of slice contents.

### Testing - Known Answer Tests (audit-3 M-03 assurance)

A new `tests/test-kat.js` suite pins the byte-exact output of every
KDF / HMAC step in the ratchet key schedule against an INDEPENDENT
reference implementation (Node's built-in `crypto.hkdfSync` and
`crypto.createHmac`). The reference path goes through completely
different code than the production helpers (WebCrypto via
`crypto.subtle.importKey` + `deriveBits`), so byte-exact equality
across all four KATs is a meaningful cross-implementation check.

- **KAT 1** - HKDF helper byte-exact for three tuples covering the
  root-key bootstrap, initial sending-chain derivation (initiator
  role), and DH-ratchet chain-key advancement under a non-zero salt.
- **KAT 2** - initiator/responder chain labels (`InitiatorToResponder`
  and `ResponderToInitiator`) produce distinct keys for identical IKM
  and salt, AND initiator.sendingChain matches responder.receivingChain
  (the labels-must-line-up symmetry that desynchronises Alice/Bob if
  ever broken).
- **KAT 3** - chain ratchet step `CK_{n+1} = HMAC-SHA256(CK_n,
  "ChainRatchet")` pinned at `CK_1` and `CK_5` from a fixed `CK_0`.
- **KAT 4** - canonical DH-header bytes (`"pinchat-drheader-v1" ||
  u16_be(len(dh)) || dh || u32_be(rc)`) byte-exact against a hand-built
  reference, plus an explicit tag-string assertion so a typo in the
  domain-separation prefix fails loudly.

Scope is deliberately narrow per the audit's own guidance: pin the
deterministic primitives (KDFs, HMACs, canonical encodings) and leave
the ECDH/ECDSA-driven paths to functional round-trip tests in
`test-ratchet-correctness.js`. Tests that require importing a fixed
ECDH/ECDSA private key would defeat the non-extractable property that
v0.2.0 / v0.2.5 deliberately enforced.

### Documentation - claim refinement (audit-3 H-01, H-02)

The third-pass audit pushed back on language like "the server cannot
read your messages" as too absolute given that the actual guarantee
depends on user actions and software outside the chat client itself.
README and SECURITY.md now carry an explicit **claim matrix** that
spells out what is and isn't true under three real configurations:

1. **SAS verified + integrity extension installed.** Client-side
   Double-Ratchet AEAD with SRI-checked JS. No external crypto audit;
   best-effort assurance only.
2. **SAS verified, no integrity extension.** Client-side AEAD plus
   peer identity confirmed out of band, but the server can still
   serve modified JS on the next reload and there is no automatic
   detection.
3. **SAS skipped.** Client-side AEAD is still active - the traffic is
   encrypted - but peer identity is not confirmed, so the server
   operator can mount an active MITM at handshake time and become an
   authenticated peer to each side.

The phrase "server cannot read your messages" is only true in
configurations 1 and 2. The matrix replaces ad-hoc absolute claims and
makes it explicit in user-facing copy that SAS verification is the
gate, not magic.

Deferred to v0.3.0 (already planned): widen SAS to 72 bits / 12 emoji
laid out in 4-column rows, **and** switch the SAS derivation from
PBKDF2-SHA256 100K to HKDF / HMAC. Audit-3 M-02 correctly observed
that PBKDF2 is the wrong tool for SAS - it stretches low-entropy
passwords, but the SAS inputs are uniformly-high-entropy identity
public keys plus room/transcript context. HKDF is the natural
keyed-PRF construction for deriving display bytes from public
material; the 100K iterations were never doing useful work.

## [2026-05-12] - v0.2.6

Second-pass audit follow-up. Three independent fixes that do not touch
the wire format. `hashes.json.signed` must be regenerated and re-signed
before deploy; the extension code that ships in v0.2.6 fetches the
manifest from the **v0.2.6 release tag** (not `main`), so the tag must
be pushed to GitHub *before* users update or install the extension.

### Security

- **IPv6 rate-limit bypass via /64 rotation closed (finding F-13).**
  `hash_ip` (used as identity for the PoW challenge cache and the per-IP
  rate limiters) HMAC'd the full string form of the client address. An
  attacker with a typical residential or VPS /64 allocation could rotate
  through 2^64 host suffixes (SLAAC privacy extensions, manual address
  spawning) and each address would land in a separate cache / rate-limit
  bucket, defeating per-host limits. A new `canonicalize_for_rate_limit`
  helper now zeroes the lower 64 bits of every IPv6 address before
  HMAC; IPv4 is unchanged (the 32-bit space is already host-stable).
  Seven dedicated regression tests cover the canonicalization and the
  HMAC collapse behaviour.

- **Extension manifest URL pinned to release tag (finding F-15).**
  Chrome and Firefox background scripts previously fetched
  `hashes.json.signed` from
  `https://raw.githubusercontent.com/samjanny/pinchat/main/...`. The
  `main` branch is mutable: a GitHub-write compromise (account takeover,
  malicious PR merge, stolen PAT) could overwrite the manifest the
  extensions trust, even without compromising the signing key - though
  the resulting manifest would still need a valid signature to be
  accepted, so the threat is the conjunction of GitHub-write AND
  signing-key compromise. Pinning to `v0.2.6` moves the trust anchor
  onto a tag that cannot be silently rewritten (rebases show up in
  `git log --tags --graph`). Lifecycle is now: every extension release
  bumps `GITHUB_TAG` to its own tag, and server-side releases that do
  not ship a new extension keep using the previous pinned manifest.
  Same constant value and inline comment on both Chrome and Firefox.

### Testing - regression coverage for v0.2.5 fixes (finding F-16)

Three new tests close the gap flagged by the second-pass audit. The
pre-v0.2.5 builds had tests for the *generic patterns* but not for
the specific production code paths the fixes hardened.

- **F-02 regression - `IdentityKeyManager` production path**
  (`tests/test-security.js` test 5). The pre-v0.2.5 generic test (test 3)
  only verified that `subtle.generateKey({ECDSA, P-256}, false, ...)`
  yields a non-extractable private key. Test 5 instantiates the actual
  `IdentityKeyManager`, calls `generateIdentityKeypair()`, asserts that
  `pkcs8` export of the private side rejects, that `raw` export of the
  public side succeeds (65 bytes, uncompressed P-256), and runs a full
  sign+verify roundtrip through `IdentityKeyManager.sign` /
  `IdentityKeyManager.verify`. Catches any future regression that
  reintroduces an extractable intermediate.

- **F-07 regression - JWT algorithm pin + required `exp`** (three
  Rust tests in `src/jwt.rs`):
  - `test_token_rejects_hs384_signature` and
    `test_token_rejects_hs512_signature` forge tokens signed with the
    same MAC secret but a different algorithm in the header, and
    assert `verify_token` rejects them. The HS256-pin enforced by
    `Validation::new(Algorithm::HS256)` is the gate under test.
  - `test_token_rejects_missing_exp` builds a token whose payload
    omits the `exp` claim entirely (using a side struct since
    `WsTokenClaims` always has `exp: u64`), and asserts rejection by
    the `set_required_spec_claims(["exp"])` gate.

- **F-10 regression - encrypt-path rollback on AEAD failure**
  (`tests/test-ratchet-correctness.js`). Warms up a Double Ratchet
  pair, snapshots `Ns` / `ratchetCount` / `sendingChain.messageNumber`
  / `sendingChain.chainKeyMaterial` (byte-copy) / `DHsSignature`,
  monkey-patches `webcrypto.subtle.encrypt` to throw exactly once,
  calls `encryptMessage`, asserts it propagates the throw, then
  byte-compares every snapshotted field against post-failure state.
  Finally restores the real `encrypt` and verifies that the next
  legitimate `encryptMessage` produces the same counter the failed
  one would have produced (chain was not consumed), and that the peer
  decrypts the recovered message.

## [2026-05-12] - v0.2.5

Cryptographic-audit follow-up patch release. Wire protocol unchanged
(still v1). Existing v1 clients remain interoperable with the patched
server, and vice-versa. `hashes.json.signed` must be regenerated and
re-signed out-of-band with the maintainer's signing key before deploy -
`static/js/identity.js`, `static/js/double-ratchet.js` and the
JWT-bearing path in the server binary have changed.

### Security (hygiene)

- **Identity private key no longer transits the JS heap as PKCS#8
  (finding F-02).** `IdentityKeyManager.generateIdentityKeypair` used
  to create the ECDSA P-256 keypair with `extractable: true`, export
  the private side to PKCS#8, re-import it as `extractable: false`,
  and `fill(0)` the buffer. The window between export and re-import
  briefly placed the raw private key bytes in the JS heap as a
  reachable ArrayBuffer; an XSS or hostile extension running during
  identity creation (every 24 h on TTL refresh) could exfiltrate the
  long-term identity key and from there forge ECDSA signatures on DH
  ratchet rotations - bypassing the MITM defense introduced in v0.2.0.
  The new code calls `generateKey(..., false, ['sign', 'verify'])`
  directly: per WebCrypto §13, the public side of an asymmetric ECDSA
  keypair is always extractable regardless of the parameter, so
  peer-exchange and SAS still work; the private side is
  non-extractable from creation and never reachable to JS.

- **JWT verification pins HS256 explicitly (finding F-07).**
  `verify_token` used `Validation::default()`, which in
  `jsonwebtoken 10.x` happens to accept only HS256 - but as
  documentation, not type-system enforcement. A future minor that
  widened the default would silently weaken verification. The path
  is now `Validation::new(Algorithm::HS256)` with
  `set_required_spec_claims(["exp"])` so a token missing the
  expiration claim is rejected outright instead of silently skipping
  the expiry check.

- **Encrypt path gained a `_drSnapshot` rollback for symmetry with
  the decrypt path (finding F-10).** `_encryptMessageImpl` mutates
  `Ns`, the sending chain, and (if a send-side DH ratchet fires)
  `DHs`/`rootKey`/`ratchetCount` across multiple `await` points.
  WebCrypto encrypt failure on valid AES-GCM inputs is practically
  zero, so this is defence-in-depth rather than a bug fix, but the
  asymmetry between encrypt (no snapshot) and decrypt (snapshot +
  `Object.assign` on AEAD failure) was a code-review hazard. Both
  directions now snapshot before mutation and roll back on any
  thrown error.

### Documentation

- **`SECURITY.md` doc-drift reconciled (findings F-05, F-11).**
  - Replay cache default corrected: 10 000 -> 1 000 entries
    (`src/config.rs`).
  - Login-stash safety-net TTL corrected: 30 s -> 5 min
    (`static/js/login-stash.js`).
  - PBKDF2-100K cost claim recalibrated: the previous "≈10 s on
    consumer hardware" is off by ~100×. Updated to reflect actual
    measurements (~30-100 ms on a modern desktop browser with
    hardware SHA-256; ~25 000 PBKDF2-100K/s on an RTX 4090-class
    GPU). The 48-bit SAS output is the binding constraint, not the
    iteration count; protocol v2 will widen the SAS to 72 bits.
  - SAS stability claim corrected: identity persistence (24 h
    IndexedDB TTL) keeps the PBKDF2 *password* stable across
    reconnects, but the *salt* incorporates per-handshake nonces and
    timestamps, so the emoji code itself still changes on every
    reconnect. `markSASVerified()` keeps the UI from re-prompting
    within a single page lifetime; tab refresh re-prompts. Protocol
    v2 will drop nonces/timestamps from the salt to make SAS truly
    stable for the identity TTL.
  - Bootstrap-key `sessionStorage` direct-path stash documented as
    an **accepted trade-off**: the stash survives for the lifetime
    of the tab because `copyLink()` (v0.2.4) and
    `resetToBootstrapKey()` both depend on it. Mitigation is the
    strict CSP + SRI bound on script execution, plus the
    `extractable: false` import that keeps the live `CryptoKey`
    handle opaque even when an attacker reads the raw fragment from
    `sessionStorage`.
  - Identity-keypair generation pattern updated to describe the
    new single-call path (no PKCS#8 round-trip).

### Outstanding (deferred to v0.3.0 protocol-v2)

- F-01 (widen SAS to 72 bits / 12 emoji, drop per-handshake salt)
- F-03 (bind room_id + sorted identity keys into the DH-header sig)
- F-04 (collapse SAS salt to `(IK_A, IK_B, room_id)` only)
- F-06 (`pn` in AAD)
- F-08 (`v` in AAD)
- F-09 (uniform BE on AAD numeric fields)

All six require a wire-format change; hard cut from v1, no
negotiation. See PROTOCOL.md at the next bump.

## [2026-05-12] - v0.2.4

Single-fix patch release. Wire protocol unchanged; `hashes.json.signed`
re-signed (only `static/js/app.js` and the chat HTML SRI line moved).

### Fixed

- **`Copy link` produced a fragment-less invite URL.** v0.2.3 moved the
  bootstrap secret out of `window.location.hash` into `sessionStorage`
  on first import (C-06), so `window.location.href` no longer carries
  `#key=...` for the rest of the session. The header `Copy link` button
  just read `location.href` and handed peers a URL with no key - they
  loaded the chat page, `extractKeyFromURL` found neither a fragment
  nor a stash for *their* tab, and the handshake never started.
  `copyLink()` now falls back to `sessionStorage['pinchat_hash:'+pathname]`
  when the live hash is empty, reconstructing `origin + pathname +
  search + #key=...` before writing to the clipboard. The URL bar itself
  stays scrubbed - that is intentional anti-leak behaviour from v0.2.3
  and the button is the supported share channel.

## [2026-05-11] - v0.2.3

Security and UX patch release driven by a full audit pass on the 1:1
chat path. Wire protocol unchanged (still v1); existing v1 clients
remain interoperable with the patched server, and vice-versa. The
`hashes.json.signed` manifest needs to be regenerated and re-signed
out-of-band with the maintainer's signing key before deploy - the
shipped JS bytes have changed across this release.

### Security (high)

- **Double Ratchet - concurrent send race fixed.** `encryptMessage()`
  and `decryptMessage()` mutate `Ns`/`Nr`/chain state/`DHs`/`DHr`/
  `rootKey` across multiple `await` points. Two overlapping calls
  (rapid double-tap on Send, paste-then-Enter, send-while-image-upload)
  could observe a half-mutated state: counter already reserved on the
  sending chain but `chainKeyMaterial` not yet ratcheted, so the
  produced message key was `HMAC(CK_0, "MessageKey-1")` instead of
  `HMAC(CK_1, "MessageKey-1")`. The peer could not derive it; AEAD
  failed; the user saw a false MITM warning while the legitimate
  message was rolled back. A promise-mutex now serialises every
  state-mutating call through a single chain shared by both directions
  (the receive-side DH ratchet rotates the sending chain too, so
  per-direction locks would not have been enough). The WebSocket
  inbound dispatch in `websocket.js` also runs through a serial queue
  so application-level handlers in `app.js` observe messages in arrival
  order.
- **Double Ratchet - cross-DH late delivery fixed.** A delayed message
  whose key was already sitting in `this.skippedKeys` (because the
  receiver had ratcheted past it during a peer DH rotation) used to hit
  the `isNewKey` branch first, since `header.dh` no longer matched
  `this.DHrRaw`. That triggered a spurious `performDHRatchetOnReceive`
  on what was actually an old key; AEAD failed and the message was
  silently lost despite its key being on disk. The receive path now
  checks `skippedKeys` *before* the `isNewKey` branch and returns the
  plaintext flagged `_outOfOrder = true` without touching chain state.
- **Double Ratchet DH keypairs imported / generated non-extractable.**
  The handshake ECDH keypair was already created with
  `extractable: false`, but the DH keypairs the Double Ratchet rotates
  on every send-side and receive-side ratchet were `true`. The public
  side of an asymmetric WebCrypto key is always extractable regardless
  of the parameter, so `exportKey('raw', publicKey)` for header
  construction still works; the `true` was only weakening the *private*
  side under XSS / extension compromise. Same change applied to peer
  DH public keys (`this.DHr`) - `skipMessageKeys` now reads raw bytes
  from the existing `this.DHrRaw` cache instead of `exportKey`-ing the
  imported handle.
- **Bootstrap fragment preserved across the `/login` redirect.** The
  `require_auth` middleware used to issue a bare `Redirect::to("/login")`
  when an unauthenticated user clicked `/c/<uuid>#key=<base64>`. After
  the round-trip, the fragment was lost and the user landed on `/` with
  no way back to the room - usability bug *and*, depending on browser,
  the bootstrap secret had transited through `/login`'s URL bar
  visible to anything reading `window.location.hash` on the login page.
  The middleware now redirects to `/login?redirect=<path-and-query>`
  with an open-redirect guard, and a head-loaded `login-stash.js` runs
  before the form renders to move the fragment into `sessionStorage`
  keyed for the chat page and scrub the URL bar.
- **Bootstrap key moved out of the URL bar on the chat page itself.**
  `crypto.js#extractKeyFromURL` now stashes the fragment bytes in
  `sessionStorage` and rewrites the URL via `history.replaceState`
  immediately after the first successful AES-GCM import. Reload still
  works (sessionStorage survives), `resetToBootstrapKey()` still works,
  and the secret is no longer visible in the address bar for the
  entire chat session.
- **JTI conservation in the WebSocket upgrade.** `ws_handler` used to
  call `state.consume_token(jti)` *before* the Origin allowlist check.
  A cross-origin upgrade attempt (hostile script with a stolen session
  cookie, browser navigation race) burned the JTI and locked the
  legitimate client out for the remaining 30 s of TTL. The reorder
  pushes `consume_token` to *last*, after every stateless gate
  (subprotocol, JWT signature, room claim, Origin) has passed. New
  `rejects_bad_origin_preserves_jti` test asserts the property
  directly against `state.consumed_tokens`.

### UX

- **Identity keypair persisted in IndexedDB for SAS continuity.** The
  ECDSA P-256 identity that signs DH headers was previously regenerated
  on every page load, which meant the SAS code a user had verified
  out-of-band stopped matching the next time they reopened the chat.
  Pressure to skip verification followed mechanically. The keypair is
  now stored in `pinchat_identity_v1` / `keys` IndexedDB with a 24-hour
  TTL (aligned with the default `session_ttl_secs`) and a schema
  version field. Private side is non-extractable both on creation and
  after structured-clone round-trip (W3C IndexedDB §6 + WebCrypto §13
  preserve `[[extractable]]`). `IdentityKeyManager.clearStoredIdentity()`
  is the explicit forget gesture for "forget me on this device". A
  `destroy()` call from a session abort no longer wipes the persisted
  identity by default: SAS-mismatch / handshake-abort events point at
  peer substitution, not at compromise of the user's own private key.
  Privacy disclosure updated in `static/privacy.html`.

### Defensive hardening

- **Server-side `REPLAY_CACHE_MAX_PER_ROOM` default 10000 -> 1000.**
  The previous default extrapolated to roughly 1.4 GB worst case
  across 1000 rooms on a small VPS, disproportionate given the cache
  is advisory (the authoritative anti-replay is the client-side
  Double Ratchet counter). The new default still buffers about
  17 minutes of traffic at `MSG_RATE_LIMIT = 30 msg/s`. The
  ~"640 KB" comment in the previous version was wrong - the entry
  cost is closer to 136 B (hex SHA-256 String + DateTime + HashSet
  overhead), not 64 B.
- **WebSocket frame rate limiter now counts all non-Close frames.**
  Previously the `frame_rate_limit` counter only fired inside the
  `WsMessage::Text` branch of the receive loop; Binary / Ping / Pong
  floods bypassed the budget even though `tungstenite` still woke the
  recv task for each one. The classifier now matches the frame type up
  front: Close terminates, Text falls through to per-type handling,
  everything else is counted and dropped silently. Lifecycle gates
  (room TTL, max connection age) were also hoisted above the
  type-specific branch so an expired room is severed on the next
  inbound frame regardless of type.

### Hygiene

- **`crypto.js` dead-code purge.** Removed roughly 200 LOC of legacy
  in-class Chain Ratchet path (`sessionKey`, `sendingChain`,
  `receivingChain`, `ratchetActive`, `initializeChainRatchet`,
  `setSessionKey`, `resyncReceivingChain`, `getActiveKey`, `hasKey`)
  and hash-based replay scaffolding (`seenMessageHashes`,
  `hashTimestamps`, `startHashCleanup`, `cleanupOldHashes`,
  `hashPayload`) that has never been written to since the Double
  Ratchet rewrite. A perpetual `setInterval` is also gone.
- **`otherPublicKey` ephemeral imported non-extractable.** The
  stale "Must be extractable for SAS generation" comment in
  `ecdh.js` predated the move of the SAS derivation to identity keys.
- **`arraysEqual` comment de-overpromised.** The helper only ever
  compares public DH key bytes for ratchet-direction detection - no
  secret is being compared and JS engines do not give true wall-clock
  constant-time guarantees. The comment now says so plainly.

### Docs

- `SECURITY.md`: SAS output corrected from 36 bit / 6 emoji to
  48 bit / 8 emoji + hex; new "Identity Key Storage" subsection
  documenting the IndexedDB persistence; Bootstrap Key lifecycle
  updated to reflect the post-import sessionStorage move + URL scrub
  and the login-stash flow.
- `PROTOCOL.md`: AAD-TLV `BigUint64` field endianness specified as
  little-endian (current implementation behaviour, asymmetric with
  the explicit big-endian DH-header signature - a candidate for the
  next protocol bump); Bootstrap Key prose updated to match; stale
  TODO on `skipMessageKeys` replaced by the actual implementation
  behaviour.
- `README.md`: `REPLAY_CACHE_MAX_PER_ROOM` default fixed in the
  configuration table; Bootstrap Key section now describes the
  sessionStorage move and the login-stash flow; SAS section mentions
  the identity-key persistence.

### Tests

- New `tests/test-ratchet-correctness.js` covering the three
  regressions above: 50 concurrent encrypts produce strictly
  sequential counters, 30 concurrent encrypts all decrypt at the
  peer, late delivery across a DH ratchet round decrypts via
  `skippedKeys` with `_outOfOrder = true`, and DH private keys are
  non-extractable across `initialize` / send-side / receive-side
  ratchets.
- New `auth_middleware.rs` tests covering the `?redirect=` carry-through
  for `require_auth`.
- `tests/run-all-tests.js`: registered the new correctness suite.
- Existing legacy `tests/test-double-ratchet.js` and
  `tests/test-chain-ratchet.js` unchanged; they continue to import
  inlined copies of the classes and serve as static spec checks. A
  follow-up will migrate them to `require()` the production sources
  (`crypto.js` / `identity.js` / `double-ratchet.js` now export under
  CommonJS when `module.exports` is present).

### Packaging

- `static/chat.html`: SRI `integrity` attributes refreshed for
  `crypto.js`, `identity.js`, `double-ratchet.js`, `ecdh.js`, and
  `websocket.js`.
- `static/login.html`: new `login-stash.js` loaded synchronously in
  `<head>` with its own SRI integrity attribute.
- `hashes.json.signed` (extension manifest) **must be regenerated
  and re-signed** with the maintainer's offline signing key before
  the production deploy - the shipped JS bytes have changed across
  this release. See `extensions/README.md` and the signing helpers
  under `extensions/` for the procedure.

## [2026-05-07] - v0.2.2

Security patch release. Wire protocol unchanged (still v1); no client-side
changes, no deploy-ordering constraints vs. v0.2.1.

### Security (high)

- **`rustls-webpki` 0.103.8 -> 0.103.13.** Pulled in transitively via
  `axum-server` -> `tokio-rustls` -> `rustls`; closes four advisories that
  reach the TLS-terminating server path:
  - **RUSTSEC-2026-0049** - CRLs were not considered authoritative by their
    Distribution Point because of faulty matching logic.
  - **RUSTSEC-2026-0098** - name constraints for URI names were incorrectly
    accepted, so a constrained CA could issue certificates outside its
    permitted scope.
  - **RUSTSEC-2026-0099** - name constraints were accepted for certificates
    asserting a wildcard name, with the same scope-bypass effect.
  - **RUSTSEC-2026-0104** - reachable panic when parsing a malformed
    Certificate Revocation List (DoS surface on TLS handshake paths that
    consume CRLs).

### CI / tooling

- Added GitHub Actions workflows: Rust CI (fmt + clippy advisory + test),
  cargo-audit (push, PR, weekly cron), SRI consistency gate (recomputes
  asset hashes with CRLF-normalisation matching `extensions/generate-hashes.js`),
  and a Docker build verification.
- One-time `cargo fmt --all` pass across the server crate; recorded in
  `.git-blame-ignore-revs` so `git blame` skips it.

### Known informational warnings (non-blocking)

`cargo audit` still emits two warnings that do not fail the run and are
not exploitable in this codebase:

- **RUSTSEC-2026-0097** - `rand 0.8.5` unsoundness when used with a
  custom logger via `rand::rng()`. We do not register such a logger.
- **RUSTSEC-2025-0134** - `rustls-pemfile 2.2.0` is unmaintained,
  pinned transitively by `axum-server`. Tracked upstream.

## [2026-04-24] - v0.2.1

Security patch release. Wire protocol unchanged (still v1); no deploy-ordering
constraints vs. v0.2.0 clients.

### Security (high)

- **Double Ratchet - same-chain out-of-order recovery fixed.** When the receiver
  saw a message whose counter was ahead of `Nr` (e.g. message `n=2` before `n=0`
  and `n=1` on the same DH chain), the previous `decryptMessage` ratcheted the
  receiving chain forward N times *without* storing the skipped message keys, so
  the delayed predecessors could never be decrypted. Worse, if a message with
  `n < Nr` arrived (delayed from the sliding-window path), the post-decrypt
  block rewound `Nr`, desynchronising the chain and causing every subsequent
  in-order message to fail AEAD verification - a network-adjacent **session
  DoS**: any server or path that delivered `2, 0, 1` instead of `0, 1, 2`
  silently killed the session. `decryptMessage` now (a) rejects
  `messageNumber < Nr` when there is no stored skipped key, (b) calls
  `skipMessageKeys(messageNumber)` *before* decrypting forward jumps, and
  (c) advances the chain exactly once past the just-decrypted counter.
- **`skipMessageKeys` now keeps the chain counter in sync.** The helper
  ratcheted `chainKeyMaterial` forward but left `chain.messageNumber` stale, so
  from the second iteration onward it derived message keys with a wrong offset
  against the HMAC position. Combined with the fix above, this was a latent
  bug that would have produced incorrect skipped keys as soon as the code
  path was exercised beyond a single skip.
- **`messageKeyWindow` cleanup (PFS).** The `ChainRatchet` sliding window
  retained pre-derived AES-GCM `CryptoKey` handles for future counters after
  the chain ratcheted, violating forward secrecy: a memory compromise between
  two sends exposed the next 16 message keys. Fixes: `deriveMessageKey` now
  filters against `this.messageNumber` (drops the just-consumed counter);
  `deriveMessageKeyForCounter` is single-use (removes the key from the window
  on read); `ratchet()` clears the window after advancing; `reset()` clears it
  explicitly. `DoubleRatchet.destroy()` now calls `reset()` on both chains
  before dropping references, so `CryptoKey` handles do not linger until GC.

### Tests

- `tests/test-double-ratchet.js` **Test 11b** was previously documented as a
  "known limitation" - messages `0, 1` were expected to fail to decrypt after
  receiving `2` first. With the ratchet correctness fix, the test is renamed
  to *Skipped-Key Recovery* and now asserts that the delayed `0, 1` decrypt
  from stored skipped keys, and a replay of the already-consumed `0` is
  rejected.
- Inline `ChainRatchet` / `DoubleRatchet` classes in both test files mirror
  the production changes.

### Packaging

- `static/chat.html`: SRI `integrity` attributes for `crypto.js` and
  `double-ratchet.js` refreshed to match the patched bodies. The signed
  manifest (`hashes.json.signed`) must be regenerated out-of-band before
  production deploy - it requires the maintainer's signing key and is not
  included in this commit.
- `README.md` Changelog section extracted to this dedicated file; README
  now links to it.

## [2026-04-22] - v0.2.0 (protocol v1)

**First explicitly numbered wire-protocol version.** Pre-release clients and
servers are considered "v0 implicit" and are rejected after this release.
Deploy is atomic (server + static JS + HTML together); see `PROTOCOL.md` for
the full reject-code matrix.

### Security (critical)

- **Authenticated DH ratchet.** The claim that "all ephemeral keys are
  authenticated" in previous `SECURITY.md` was aspirational: the Double Ratchet
  DH rotations were actually unsigned. They are now ECDSA-signed over
  `"pinchat-drheader-v1" || len(dh):u16_be || dh || rc:u32_be`, binding the
  signature to the current ratchet round. A live MITM that swaps the DH
  header mid-session triggers `SIGNATURE_INVALID` -> WebSocket close 1008 ->
  hard identity teardown -> no auto-reconnect.
- **JWT out of the URL.** Previously the WebSocket token travelled in
  `?token=<jwt>`, so it could land in proxy access logs, referrer headers,
  and middlebox caches. Now the client offers
  `Sec-WebSocket-Protocol: pinchat.v1, pinchat.v1.jwt.<token>` and the
  server echoes back only `pinchat.v1` on the 101. `/api/ws-token` and
  `/api/rooms` additionally return `protocol_version` and
  `supported_subprotocols` so a v1 client can reject a v0 server *before*
  attempting the opaque-failure-modes WebSocket upgrade.
- **Bootstrap key zeroed after handshake.** The AES-GCM bootstrap key used
  to be retained in memory for the full session to make re-handshaking
  convenient. It is now dropped; re-handshake goes through
  `resetToBootstrapKey()` which re-extracts from the URL fragment.
  `resetToBootstrapKey()` also destroys the live `DoubleRatchet` instance
  that previous implementations left alive on peer-leave / reconnect.
- **`MAX_SKIP` aligned + global cap.** `MAX_SKIP` was 100 in
  `double-ratchet.js` and `PROTOCOL.md` but 1000 in `crypto.js`. All layers
  now agree on 100. The `skippedKeys` map gained a 1000-entry global
  FIFO-evicted cap plus pruning across DH ratchet boundaries (was
  unbounded across rounds).

### Added

- Protocol version constant `PINCHAT_PROTOCOL_VERSION = 1` in both Rust and
  JS; header field `v` is mandatory for `message`/`image` envelopes and
  serde rejects v0 shapes.
- `PROTOCOL_OR_AUTH_FAILURE` vs `CONNECTION_EXHAUSTED` separation so the
  client banner distinguishes "refresh the page" from "check your network".
- Async error boundary wrappers around `onMessage`, `onConnected`, and the
  `ECDHKeyExchange.startTimeout` callback - unhandled promise rejections
  from the new teardown paths can no longer escape silently.
- Integration tests for the WebSocket upgrade handshake (bound listener +
  raw TCP): reject paths for missing subprotocol, v0 subprotocol, missing
  JWT, expired JWT, wrong `room_id`, plus the full 101 success case that
  asserts the server never echoes the `pinchat.v1.jwt.*` companion.

### Removed

- `dh_ratchet` message type (the server previously relayed these; dead
  code after the Signal-style receive-side ratchet). This removed a
  gratuitous traffic-amplification surface.
- `?token=` query-string authentication for `/ws/:room_id`.
- Optional `header` on `message` / `image` envelopes.

## [2026-04-21]

### Added
- **Proton-style UI refresh** with full light/dark theme toggle. A floating control
  (top-right on every page) persists the choice in `localStorage`; the OS
  `prefers-color-scheme` setting is honored when no explicit preference is stored.
- New design tokens (radius scale, typography scale, softer shadow layers) and an
  `[data-theme="dark"]` block covering every component.

### Fixed
- **E2E encryption key leak via login redirect URL.** When a `/api/ws-token/*` or
  `/api/rooms` request returned 401, the client previously concatenated
  `window.location.hash` into the `?redirect=` query parameter. Because the
  fragment carries the symmetric room key (`#key=...`), this caused the key to be
  sent to the server - and therefore to any reverse-proxy / CDN / browser-history
  / `Referer` sink. The redirect now strips the fragment, stashes it in
  `sessionStorage` (tab-scoped) before navigating, and `extractKeyFromURL()`
  restores it via `history.replaceState` on the first read after login.

### Security
- **Fail-closed startup.** The server now refuses to boot when authentication is
  not configured unless `ALLOW_ANONYMOUS=true` is set explicitly (outside
  development), and refuses to boot when `FORCE_HTTP=true` is combined with
  `FORCE_SECURE_COOKIES` unset in production.
- `handlers/ws_token.rs`: collapsed three sequential `DashMap` reads into one
  atomic `get()` to close a read race on room state.
- `handlers/auth.rs`: stopped logging session IDs, CSRF tokens, and raw cookie
  headers via `tracing::debug` to avoid secret material reaching log sinks.
- `jwt.rs` / `handlers/websocket.rs`: widened token TTL from `i64` to `u64`.
- **Reproducible builds.** Dockerfile pinned to `rust:1.85-bookworm` (was nightly),
  `Cargo.lock` committed, image built with `cargo build --release --locked`.

## Earlier

- **Extension manifest v1.2.0** with anti-downgrade sequence numbers, ECDSA
  P-256 signatures, and SRI-in-DOM verification (the extension reads the
  integrity attributes actually parsed by the browser, not a separate fetch).
- Comprehensive DoS/DDoS stress-test suite (`stress-tests/`).
- `WEBSITE_DIR` env var for custom frontends with safe fallback to `/static`.
- SAS verification entropy raised from 36 to 48 bits.
- WebSocket heartbeat ping every 30s; non-root container user; fail-closed
  behaviour on room TTL drift.

See `git log` for a complete per-commit history.
