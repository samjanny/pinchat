#!/usr/bin/env node

/**
 * MLS session orchestration - creator/Joiner Welcome flow.
 *
 * This deliberately exercises MLSSession rather than calling Group join
 * helpers directly. It covers the Commit buffering and committer binding
 * that the browser uses before accepting a Welcome.
 */

const path = require('path');

const MLS_DIR = path.join(__dirname, '..', 'static', 'js', 'mls');

// mls-session.js is browser-oriented and expects the modules to have been
// loaded into self.MLS in the order used by chat.html. Expose the CommonJS
// versions through the same namespace so this test follows the browser path.
global.self = global;
global.MLS = {
    Codec: require(path.join(MLS_DIR, 'codec.js')),
    TreeMath: require(path.join(MLS_DIR, 'tree-math.js')),
    P384: require(path.join(MLS_DIR, 'p384.js')),
    CipherSuite: require(path.join(MLS_DIR, 'ciphersuite.js')),
    HPKE: require(path.join(MLS_DIR, 'hpke.js')),
    Signature: require(path.join(MLS_DIR, 'signature.js')),
    Labeled: require(path.join(MLS_DIR, 'labeled.js')),
    KeySchedule: require(path.join(MLS_DIR, 'key-schedule.js')),
    TranscriptHashes: require(path.join(MLS_DIR, 'transcript-hashes.js')),
    Nodes: require(path.join(MLS_DIR, 'nodes.js')),
    TreeHash: require(path.join(MLS_DIR, 'tree-hash.js')),
    ParentHash: require(path.join(MLS_DIR, 'parent-hash.js')),
    RatchetTree: require(path.join(MLS_DIR, 'ratchet-tree.js')),
    TreeKEM: require(path.join(MLS_DIR, 'tree-kem.js')),
    GroupContext: require(path.join(MLS_DIR, 'group-context.js')),
    KeyPackage: require(path.join(MLS_DIR, 'key-package.js')),
    MLSMessage: require(path.join(MLS_DIR, 'mls-message.js')),
    GroupInfo: require(path.join(MLS_DIR, 'group-info.js')),
    Welcome: require(path.join(MLS_DIR, 'welcome.js')),
    Framing: require(path.join(MLS_DIR, 'framing.js')),
    Proposal: require(path.join(MLS_DIR, 'proposal.js')),
    Commit: require(path.join(MLS_DIR, 'commit.js')),
    PublicMessage: require(path.join(MLS_DIR, 'public-message.js')),
    SecretTree: require(path.join(MLS_DIR, 'secret-tree.js')),
    PrivateMessage: require(path.join(MLS_DIR, 'private-message.js')),
    Group: require(path.join(MLS_DIR, 'group.js')),
};
require(path.join(__dirname, '..', 'static', 'js', 'mls-session.js'));

const { MLSSession } = global;
const { WireFormat } = global.MLS.MLSMessage;
const DEFAULT_PSK = new Uint8Array(32).fill(0x3c);

let passed = 0;
let failed = 0;

function assert(condition, name, detail = '') {
    if (condition) {
        console.log(`  OK   ${name}`);
        passed += 1;
    } else {
        console.log(`  FAIL ${name}${detail ? ` - ${detail}` : ''}`);
        failed += 1;
    }
}

function equalBytes(a, b) {
    return Buffer.from(a).equals(Buffer.from(b));
}

function bytesTag(bytes) {
    return Buffer.from(bytes || []).toString('base64url');
}

function deferred() {
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => {
        resolve = res;
        reject = rej;
    });
    return { promise, resolve, reject };
}

async function signatureKeyFingerprint(group, leafIndex) {
    const leaf = global.MLS.RatchetTree.leafFor(
        group.ratchetTree, leafIndex,
    );
    const digest = await global.MLS.Labeled.sha256(leaf.signatureKey);
    return Buffer.from(digest).toString('hex');
}

async function bootstrapProofForSender({
    pskSecret,
    groupId,
    creatorKeyHash,
    senderId,
    keyPackageBytes,
}) {
    const encoder = new global.MLS.Codec.Encoder();
    encoder.writeOpaque(new TextEncoder().encode(
        'pinchat-mls-key-package-bootstrap-proof-v1',
    ));
    encoder.writeOpaque(groupId);
    encoder.writeOpaque(creatorKeyHash);
    encoder.writeOpaque(new TextEncoder().encode(senderId));
    encoder.writeOpaque(keyPackageBytes);
    return global.MLS.Codec.bytesToBase64Url(
        await global.MLS.HPKE.hmacSha256(pskSecret, encoder.bytes()),
    );
}

function latestRoster(events) {
    return events.filter((event) => event.kind === 'roster').at(-1);
}

function captureLiveGroup(session) {
    const group = session.group;
    return {
        reference: group,
        epoch: group.epoch,
        nLeaves: group.nLeaves,
        tree: bytesTag(global.MLS.Nodes.ratchetTreeBytes(group.ratchetTree)),
        treeHash: bytesTag(group.treeHash),
        confirmedTranscriptHash: bytesTag(group.confirmedTranscriptHash),
        interimTranscriptHash: bytesTag(group.interimTranscriptHash),
        senderRatchetGeneration: group.senderRatchetGeneration,
        epochSecrets: Object.fromEntries(Object.entries(group.epochSecrets)
            .map(([name, value]) => [name, bytesTag(value)])),
        leafPrivateKey: group.leafKeyPair.privateKey,
        leafPublicKey: group.leafKeyPair.publicKey,
        leafPublicKeyBytes: bytesTag(group.leafKeyPair.publicKeyBytes),
        chainStateCount: group._chainStates.size,
        consumedCount: group.consumedByLeaf.size,
        previousEpoch: group._prevEpoch,
    };
}

function liveGroupMatches(session, before) {
    const after = captureLiveGroup(session);
    return after.reference === before.reference
        && after.epoch === before.epoch
        && after.nLeaves === before.nLeaves
        && after.tree === before.tree
        && after.treeHash === before.treeHash
        && after.confirmedTranscriptHash === before.confirmedTranscriptHash
        && after.interimTranscriptHash === before.interimTranscriptHash
        && after.senderRatchetGeneration === before.senderRatchetGeneration
        && JSON.stringify(after.epochSecrets) === JSON.stringify(before.epochSecrets)
        && after.leafPrivateKey === before.leafPrivateKey
        && after.leafPublicKey === before.leafPublicKey
        && after.leafPublicKeyBytes === before.leafPublicKeyBytes
        && after.chainStateCount === before.chainStateCount
        && after.consumedCount === before.consumedCount
        && after.previousEpoch === before.previousEpoch;
}

function collectGroupSecretRefs(group) {
    const refs = [
        ...Object.values(group.epochSecrets || {}),
        group.pskSecret,
    ];
    const collectChains = (chainStates) => {
        if (!(chainStates instanceof Map)) return;
        for (const state of chainStates.values()) {
            refs.push(state.secret);
            for (const value of state.skipped.values()) {
                refs.push(value.key, value.nonce);
            }
        }
    };
    collectChains(group._chainStates);
    if (group._prevEpoch) {
        refs.push(group._prevEpoch.senderDataSecret);
        collectChains(group._prevEpoch.chainStates);
    }
    return refs.filter((value) => value instanceof Uint8Array);
}

function mutateProposalEnvelope(envelope, mutate) {
    const pmBytes = global.MLS.Codec.base64UrlToBytes(envelope.payload);
    const pm = global.MLS.PublicMessage.parsePublicMessage(
        pmBytes,
        (decoder, contentType) => {
            if (contentType !== global.MLS.Framing.ContentType.PROPOSAL) {
                throw new Error(`expected Proposal, got content_type ${contentType}`);
            }
            return global.MLS.Proposal.readProposal(decoder);
        },
    );
    mutate(pm);
    return {
        ...envelope,
        payload: global.MLS.Codec.bytesToBase64Url(
            global.MLS.PublicMessage.publicMessageBytes(pm),
        ),
    };
}

async function rewriteAndResignUpdateEnvelope(session, envelope, mutateLeaf) {
    const pmBytes = global.MLS.Codec.base64UrlToBytes(envelope.payload);
    const pm = global.MLS.PublicMessage.parsePublicMessage(
        pmBytes,
        (decoder, contentType) => {
            if (contentType !== global.MLS.Framing.ContentType.PROPOSAL) {
                throw new Error(`expected Proposal, got content_type ${contentType}`);
            }
            return global.MLS.Proposal.readProposal(decoder);
        },
    );
    const leaf = pm.content.parsed.leafNode;
    mutateLeaf(leaf);
    leaf.signature = await global.MLS.Group.signLeafNodeInCommit(
        session.identity.signaturePrivateKey,
        leaf,
        session.group.groupId,
        session.group.myLeafIndex,
    );
    pm.content.payload = global.MLS.Proposal.proposalBytes(pm.content.parsed);
    const wireFormat = global.MLS.MLSMessage.WireFormat.MLS_PUBLIC_MESSAGE;
    pm.auth = {
        signature: await global.MLS.PublicMessage.signFramedContent(
            session.identity.signaturePrivateKey,
            wireFormat,
            pm.content,
            session.group._buildGroupContextStruct(),
        ),
    };
    pm.membershipTag = await global.MLS.PublicMessage.computeMembershipTag(
        session.group.epochSecrets.membershipKey,
        wireFormat,
        pm.content,
        pm.auth,
        session.group._buildGroupContextStruct(),
    );
    return {
        ...envelope,
        payload: global.MLS.Codec.bytesToBase64Url(
            global.MLS.PublicMessage.publicMessageBytes(pm),
        ),
    };
}

function parseCommitEnvelope(envelope) {
    const pmBytes = global.MLS.Codec.base64UrlToBytes(envelope.payload);
    return global.MLS.PublicMessage.parsePublicMessage(
        pmBytes,
        (decoder, contentType) => {
            if (contentType !== global.MLS.Framing.ContentType.COMMIT) {
                throw new Error(`expected Commit, got content_type ${contentType}`);
            }
            return global.MLS.Commit.readCommit(decoder);
        },
    );
}

function wrapPublicEnvelope(envelope) {
    return global.MLS.MLSMessage.serializeMLSMessage(
        WireFormat.MLS_PUBLIC_MESSAGE,
        global.MLS.Codec.base64UrlToBytes(envelope.payload),
    );
}

function proposalEnvelope(proposed) {
    const frame = global.MLS.MLSMessage.parseMLSMessage(
        proposed.proposalMessage,
    );
    if (frame.wireFormat !== WireFormat.MLS_PUBLIC_MESSAGE) {
        throw new Error('expected wrapped MLS PublicMessage proposal');
    }
    return {
        type: 'mls',
        payload: global.MLS.Codec.bytesToBase64Url(frame.body),
        wire_format: WireFormat.MLS_PUBLIC_MESSAGE,
    };
}

async function mutatePreWelcomeCandidate(envelope, mask) {
    const pm = parseCommitEnvelope(envelope);
    pm.auth.signature = Uint8Array.from(pm.auth.signature);
    pm.auth.signature[0] ^= mask;
    const body = global.MLS.PublicMessage.publicMessageBytes(pm);
    return {
        ...envelope,
        payload: global.MLS.Codec.bytesToBase64Url(body),
        commit_ref: global.MLS.Codec.bytesToBase64Url(
            await global.MLS.Labeled.sha256(body),
        ),
    };
}

async function rewriteCommitEnvelope(session, envelope, rewriteCommit) {
    const pm = parseCommitEnvelope(envelope);
    const rewrittenCommit = rewriteCommit(pm.content.parsed);
    const content = {
        ...pm.content,
        payload: global.MLS.Commit.commitBytes(rewrittenCommit),
        parsed: rewrittenCommit,
    };
    const wireFormat = global.MLS.MLSMessage.WireFormat.MLS_PUBLIC_MESSAGE;
    const groupContext = session.group._buildGroupContextStruct();
    const auth = {
        ...pm.auth,
        signature: await global.MLS.PublicMessage.signFramedContent(
            session.identity.signaturePrivateKey,
            wireFormat,
            content,
            groupContext,
        ),
    };
    const membershipTag = await global.MLS.PublicMessage.computeMembershipTag(
        session.group.epochSecrets.membershipKey,
        wireFormat,
        content,
        auth,
        groupContext,
    );
    const body = global.MLS.PublicMessage.publicMessageBytes({
        content, auth, membershipTag,
    });
    return {
        ...envelope,
        payload: global.MLS.Codec.bytesToBase64Url(body),
        commit_ref: global.MLS.Codec.bytesToBase64Url(
            await global.MLS.Labeled.sha256(body),
        ),
    };
}

async function rewriteCommitEnvelopeProposalList(session, envelope, proposalOrRefs) {
    return rewriteCommitEnvelope(session, envelope, (commit) => ({
        ...commit,
        proposals: proposalOrRefs,
    }));
}

async function echoPendingCommit(session, envelope, senderId = null) {
    await session.onRelayEnvelope({
        ...envelope,
        sender_id: senderId || session.relaySenderId,
    });
}

async function completeExchangeJoin(exchange, senderId = 'creator-test') {
    await exchange.joiner.onRelayEnvelope({
        ...exchange.commit,
        sender_id: senderId,
    });
    await exchange.joiner.onRelayEnvelope({
        ...exchange.welcome,
        sender_id: senderId,
    });
}

async function createExchange({
    acceptCommit = true,
    creatorSend = null,
    creatorCancelPendingControl = null,
    pskSecret = DEFAULT_PSK,
    expectKeyPackageError = false,
} = {}) {
    const creatorOut = [];
    const joinerOut = [];
    const creatorEvents = [];
    const joinerEvents = [];
    const creator = new MLSSession({
        role: 'creator',
        send: (envelope) => {
            creatorOut.push(envelope);
            return creatorSend ? creatorSend(envelope, creator) : true;
        },
        cancelPendingControl: creatorCancelPendingControl || (() => true),
        onEvent: (event) => creatorEvents.push(event),
        pskSecret,
        relaySenderId: 'creator-self',
    });
    await creator.start();
    const beforeAdd = captureLiveGroup(creator);
    const pins = creator.bootstrapPins;
    const joiner = new MLSSession({
        role: 'joiner',
        send: (envelope) => joinerOut.push(envelope),
        onEvent: (event) => joinerEvents.push(event),
        pskSecret,
        expectedGroupId: pins.groupId,
        expectedCreatorKeyHash: pins.creatorKeyHash,
        relaySenderId: 'joiner-1',
    });

    await joiner.start();
    const keyPackage = joinerOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_KEY_PACKAGE,
    );
    let keyPackageError = null;
    try {
        await creator.onRelayEnvelope({
            ...keyPackage,
            sender_id: 'joiner-1',
        });
    } catch (err) {
        keyPackageError = err;
        if (!expectKeyPackageError) throw err;
    }

    const commit = creatorOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE,
    );
    if (acceptCommit && commit) {
        await echoPendingCommit(creator, commit);
    }

    return {
        creator,
        joiner,
        creatorOut,
        joinerOut,
        creatorEvents,
        joinerEvents,
        beforeAdd,
        keyPackageError,
        commit,
        welcome: creatorOut.find(
            (envelope) => envelope.wire_format === WireFormat.MLS_WELCOME,
        ),
    };
}

async function main() {
    console.log('# MLS session - Welcome join orchestration');

    const proofPsk = new Uint8Array(32).fill(0x91);
    const proofCreatorOut = [];
    const proofCreatorEvents = [];
    const proofCreator = new MLSSession({
        role: 'creator',
        send: (envelope) => proofCreatorOut.push(envelope),
        onEvent: (event) => proofCreatorEvents.push(event),
        pskSecret: proofPsk,
        relaySenderId: 'proof-creator',
    });
    await proofCreator.start();
    const proofPins = proofCreator.bootstrapPins;
    const proofJoinerOut = [];
    const proofJoiner = new MLSSession({
        role: 'joiner',
        send: (envelope) => proofJoinerOut.push(envelope),
        onEvent: () => {},
        pskSecret: proofPsk,
        expectedGroupId: proofPins.groupId,
        expectedCreatorKeyHash: proofPins.creatorKeyHash,
        relaySenderId: 'proof-joiner',
    });
    await proofJoiner.start();
    const proofKeyPackage = proofJoinerOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_KEY_PACKAGE,
    );
    assert(typeof proofKeyPackage.bootstrap_proof === 'string'
        && proofKeyPackage.bootstrap_proof.length === 43,
    'joiner KeyPackage carries a canonical invite-secret possession proof');
    let invalidProofError = null;
    try {
        await proofCreator.onRelayEnvelope({
            ...proofKeyPackage,
            bootstrap_proof: Buffer.alloc(32, 0x44).toString('base64url'),
            sender_id: 'proof-joiner',
        });
    } catch (err) {
        invalidProofError = err;
    }
    assert(proofCreator.group.epoch === 0n
        && proofCreator._pendingCommit === null
        && proofCreatorOut.length === 0
        && invalidProofError?.mlsControlRejected === true
        && proofCreatorEvents.some((event) =>
            event.kind === 'error'
                && event.reason.includes('bootstrap proof is invalid')),
    'creator rejects a structurally valid KeyPackage without PSK proof before building Add');
    await proofCreator.onRelayEnvelope({
        ...proofKeyPackage,
        sender_id: 'proof-joiner',
    });
    assert(proofCreator._pendingCommit?.kind === 'add'
        && proofCreatorOut.some((envelope) =>
            envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE),
    'creator accepts the same KeyPackage when its PSK proof is valid');

    // A locally-authored Add is only a candidate until the relay echoes the
    // exact Commit. Before that ACK, neither the live epoch nor membership
    // maps may change and the Welcome must not be released.
    const exchange = await createExchange({
        acceptCommit: false,
        pskSecret: new Uint8Array(32).fill(0x4d),
    });
    assert(Boolean(exchange.commit), 'creator emitted an Add Commit');
    assert(!exchange.welcome, 'creator withholds Welcome before Commit echo');
    assert(liveGroupMatches(exchange.creator, exchange.beforeAdd),
        'unacknowledged Add leaves live MLS state byte-for-byte unchanged');
    assert(exchange.creator.state === 'awaiting-keypackage'
        && exchange.creator._leafBySenderId.size === 0,
    'unacknowledged Add leaves session membership state unchanged');
    assert(Boolean(exchange.creator._pendingCommit),
        'unacknowledged Add is retained as PendingCommit');
    assert(exchange.creator.shouldHandleOwnEnvelope({
        ...exchange.commit, sender_id: 'creator-self',
    }), 'only the exact pending Commit is recognized as an own-echo ACK');
    assert(!exchange.creator.shouldHandleOwnEnvelope({
        ...exchange.commit, sender_id: 'attacker-route',
    }), 'matching Commit bytes from a different relay route are not an own-echo ACK');
    const mismatchedPayload = exchange.commit.payload.slice(0, -1)
        + (exchange.commit.payload.endsWith('A') ? 'B' : 'A');
    assert(!exchange.creator.shouldHandleOwnEnvelope({
        ...exchange.commit, payload: mismatchedPayload, sender_id: 'creator-self',
    }), 'non-matching own PublicMessage is not accepted as Commit ACK');

    const supersededGroup = exchange.beforeAdd.reference;
    const supersededSecretRefs = [
        ...Object.values(supersededGroup.epochSecrets),
        ...[...supersededGroup._chainStates.values()].map((state) => state.secret),
    ].filter((value) => value instanceof Uint8Array);
    await echoPendingCommit(exchange.creator, exchange.commit);
    exchange.welcome = exchange.creatorOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_WELCOME,
    );
    assert(Boolean(exchange.welcome), 'creator emitted a Welcome');
    assert(typeof exchange.commit.key_package_ref === 'string'
        && exchange.commit.key_package_ref === exchange.welcome.key_package_ref
        && exchange.commit.key_package_ref === exchange.joiner._keyPackageRef,
    'Add Commit and Welcome carry the joiner KeyPackageRef');
    assert(typeof exchange.commit.commit_ref === 'string'
        && exchange.commit.commit_ref === exchange.welcome.commit_ref,
    'Add Commit and Welcome carry the same payload-derived commit_ref');
    assert(exchange.creator._pendingCommit === null,
        'Commit echo atomically clears PendingCommit');
    assert(exchange.creator.group.epoch === exchange.beforeAdd.epoch + 1n,
        'Commit echo atomically installs candidate epoch');
    assert(Object.keys(supersededGroup.epochSecrets).length === 0
        && supersededGroup._chainStates.size === 0
        && supersededSecretRefs.every((bytes) => bytes.every((byte) => byte === 0)),
    'accepted PendingCommit erases the superseded Group secret copy');

    // WebSocketManager reports a synchronous send rejection with `false`.
    // The candidate must be discarded without changing the live Group or
    // consuming the sender-to-leaf binding.
    let rejectedCandidate = null;
    let rejectedCandidateSecretRefs = [];
    const sendFailure = await createExchange({
        acceptCommit: false,
        expectKeyPackageError: true,
        creatorSend: (envelope, creator) => {
            if (envelope.wire_format !== WireFormat.MLS_PUBLIC_MESSAGE) return true;
            rejectedCandidate = creator._pendingCommit.candidateGroup;
            rejectedCandidateSecretRefs = [
                ...Object.values(rejectedCandidate.epochSecrets),
                ...[...rejectedCandidate._chainStates.values()]
                    .map((state) => state.secret),
                ...(rejectedCandidate._prevEpoch
                    ? [rejectedCandidate._prevEpoch.senderDataSecret,
                        ...[...rejectedCandidate._prevEpoch.chainStates.values()]
                            .map((state) => state.secret)]
                    : []),
            ].filter((value) => value instanceof Uint8Array);
            return false;
        },
    });
    assert(Boolean(sendFailure.commit) && !sendFailure.welcome,
        'transport-rejected Add emits neither an accepted Commit nor Welcome');
    assert(liveGroupMatches(sendFailure.creator, sendFailure.beforeAdd),
        'transport-rejected Add leaves live MLS state byte-for-byte unchanged');
    assert(sendFailure.creator._pendingCommit === null
        && sendFailure.creator._leafBySenderId.size === 0,
    'transport-rejected Add clears candidate and preserves membership maps');
    assert(rejectedCandidate
        && Object.keys(rejectedCandidate.epochSecrets).length === 0
        && rejectedCandidate._chainStates.size === 0
        && rejectedCandidate._prevEpoch === null
        && rejectedCandidateSecretRefs.every(
            (bytes) => bytes.every((byte) => byte === 0),
        ),
    'transport rejection erases all speculative candidate secrets');
    const sendFailureError = sendFailure.creatorEvents.find(
        (event) => event.kind === 'error'
            && event.reason.includes('transport rejected envelope'),
    );
    assert(Boolean(sendFailureError),
        'transport-rejected Commit surfaces a fail-closed error');
    assert(sendFailure.keyPackageError?.mlsRetryControl === true,
        'transport-rejected Add leaves its KeyPackage unacknowledged for replay');

    // Once the KeyPackage has passed deterministic admission validation, a
    // transient local candidate-construction failure must not turn into an
    // ACK-compatible success. Reconnect/replay can then retry the same
    // ordered KeyPackage from the unchanged relay cursor.
    const retryCreatorOut = [];
    const retryJoinerOut = [];
    const retryPsk = new Uint8Array(32).fill(0x27);
    const retryCreator = new MLSSession({
        role: 'creator',
        send: (envelope) => retryCreatorOut.push(envelope),
        pskSecret: retryPsk,
        relaySenderId: 'creator-retry',
    });
    await retryCreator.start();
    const retryPins = retryCreator.bootstrapPins;
    const retryJoiner = new MLSSession({
        role: 'joiner',
        send: (envelope) => retryJoinerOut.push(envelope),
        pskSecret: retryPsk,
        expectedGroupId: retryPins.groupId,
        expectedCreatorKeyHash: retryPins.creatorKeyHash,
        relaySenderId: 'joiner-retry',
    });
    await retryJoiner.start();
    const retryKeyPackage = retryJoinerOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_KEY_PACKAGE,
    );
    const originalKeyPackageHandler =
        retryCreator._handleIncomingKeyPackage.bind(retryCreator);
    retryCreator._handleIncomingKeyPackage = async () => false;
    let retryControlError = null;
    try {
        await retryCreator.onRelayEnvelope({
            ...retryKeyPackage,
            sender_id: 'joiner-retry',
        });
    } catch (err) {
        retryControlError = err;
    }
    retryCreator._handleIncomingKeyPackage = originalKeyPackageHandler;
    assert(retryControlError?.mlsRetryControl === true
        && retryCreator.group.epoch === 0n
        && retryCreator._pendingCommit === null
        && retryCreatorOut.length === 0,
    'validated KeyPackage staging failure requires replay without state advance');

    // A Commit can pass WebSocket.send yet be refused by a tighter relay
    // quota. The direct rejection must destroy the same isolated candidate;
    // waiting forever for an echo would otherwise deadlock all MLS work.
    const quotaRejected = await createExchange({
        acceptCommit: false,
        pskSecret: new Uint8Array(32).fill(0x5e),
    });
    const quotaCandidate = quotaRejected.creator._pendingCommit.candidateGroup;
    const quotaSecretRefs = [
        ...Object.values(quotaCandidate.epochSecrets),
        ...[...quotaCandidate._chainStates.values()]
            .map((state) => state.secret),
    ].filter((value) => value instanceof Uint8Array);
    const consumedRejection = await quotaRejected.creator.onTransportRejection({
        type: 'mlsrejected',
        commit_ref: quotaRejected.commit.commit_ref,
        reason: 'commit_rate_limited',
        retry_after_secs: 3600,
    });
    assert(consumedRejection
        && quotaRejected.creator._pendingCommit?.candidateGroup === quotaCandidate
        && liveGroupMatches(quotaRejected.creator, quotaRejected.beforeAdd),
    'relay quota rejection retains PendingCommit without advancing live MLS state');
    assert(Object.keys(quotaCandidate.epochSecrets).length > 0
        && quotaSecretRefs.some(
            (bytes) => bytes.some((byte) => byte !== 0),
        ),
    'relay quota rejection retains the exact candidate for byte-identical retry');
    assert(quotaRejected.creatorEvents.some((event) =>
        event.kind === 'error' && event.reason.includes('retrying after 3600 seconds')),
    'relay quota rejection reports an actionable retry interval');
    await echoPendingCommit(quotaRejected.creator, quotaRejected.commit);
    assert(quotaRejected.creator._pendingCommit === null
        && quotaRejected.creator.group === quotaCandidate,
    'a later acceptance echo installs the retained rate-limited candidate');

    const roomLimited = await createExchange({
        acceptCommit: false,
        pskSecret: new Uint8Array(32).fill(0x5f),
    });
    const roomLimitedConsumed =
        await roomLimited.creator.onTransportRejection({
            type: 'mlsrejected',
            commit_ref: roomLimited.commit.commit_ref,
            reason: 'room_rate_limited',
            retry_after_secs: 1,
        });
    assert(roomLimitedConsumed
        && roomLimited.creator._pendingCommit !== null
        && liveGroupMatches(roomLimited.creator, roomLimited.beforeAdd)
        && roomLimited.creatorEvents.some((event) =>
            event.reason?.includes('room traffic limit')
            && event.reason.includes('retrying after 1 seconds')),
    'aggregate room rejection retains the exact Commit candidate for retry');

    // Correlation and creator-role failures are permanent relay decisions,
    // not retry windows. They must cancel the byte-identical queued control,
    // destroy the candidate, and leave the accepted epoch untouched.
    for (const [reason, marker, pskByte] of [
        ['unknown_key_package_ref', 'KeyPackageRef', 0x60],
        ['commit_correlation_conflict', 'correlation conflicts', 0x62],
    ]) {
        const cancelledControls = [];
        const permanentlyRejected = await createExchange({
            acceptCommit: false,
            pskSecret: new Uint8Array(32).fill(pskByte),
            creatorCancelPendingControl: (envelope) => {
                cancelledControls.push(envelope);
                return true;
            },
        });
        const rejectedCandidate =
            permanentlyRejected.creator._pendingCommit.candidateGroup;
        const rejectedSecretRefs =
            collectGroupSecretRefs(rejectedCandidate);
        const consumedPermanentRejection =
            await permanentlyRejected.creator.onTransportRejection({
                type: 'mlsrejected',
                commit_ref: permanentlyRejected.commit.commit_ref,
                reason,
                retry_after_secs: 0,
            });
        assert(consumedPermanentRejection
            && permanentlyRejected.creator._pendingCommit === null
            && liveGroupMatches(
                permanentlyRejected.creator,
                permanentlyRejected.beforeAdd,
            )
            && cancelledControls.length === 1
            && cancelledControls[0] === permanentlyRejected.commit,
        `permanent ${reason} rejection cancels exact control without epoch advance`);
        assert(Object.keys(rejectedCandidate.epochSecrets).length === 0
            && rejectedCandidate._chainStates.size === 0
            && rejectedCandidate._prevEpoch === null
            && rejectedSecretRefs.every(
                (bytes) => bytes.every((byte) => byte === 0),
            )
            && permanentlyRejected.creatorEvents.some((event) =>
                event.kind === 'error'
                    && event.reason.includes(marker)),
        `permanent ${reason} rejection erases candidate secrets and reports cause`);
    }

    const creatorBindingRejected = await createExchange({
        acceptCommit: false,
        pskSecret: new Uint8Array(32).fill(0x61),
        creatorCancelPendingControl: () => true,
    });
    const rejectedCreatorCandidate =
        creatorBindingRejected.creator._pendingCommit.candidateGroup;
    const rejectedCreatorCandidateSecrets =
        collectGroupSecretRefs(rejectedCreatorCandidate);
    const rejectedCreatorLiveGroup = creatorBindingRejected.creator.group;
    const rejectedCreatorLiveSecrets =
        collectGroupSecretRefs(rejectedCreatorLiveGroup);
    let creatorBindingError = null;
    try {
        await creatorBindingRejected.creator.onTransportRejection({
            type: 'mlsrejected',
            commit_ref: creatorBindingRejected.commit.commit_ref,
            reason: 'not_group_creator',
            retry_after_secs: 0,
        });
    } catch (err) {
        creatorBindingError = err;
    }
    assert(
        creatorBindingError?.mlsFatalState === true
        && creatorBindingRejected.creator.state === 'desynced'
        && creatorBindingRejected.creator.group === null
        && creatorBindingRejected.creator._pendingCommit === null
        && creatorBindingRejected.creatorEvents.some((event) =>
            event.kind === 'desynced'
            && event.reason.includes('not the group creator')),
        'creator-binding rejection terminates the locally misbound MLS session',
    );
    assert(
        Object.keys(rejectedCreatorCandidate.epochSecrets).length === 0
        && rejectedCreatorCandidateSecrets.every(
            (bytes) => bytes.every((byte) => byte === 0),
        )
        && Object.keys(rejectedCreatorLiveGroup.epochSecrets).length === 0
        && rejectedCreatorLiveSecrets.every(
            (bytes) => bytes.every((byte) => byte === 0),
        ),
        'creator-binding rejection wipes candidate and accepted epoch secrets',
    );

    const postAcceptanceCreatorBinding = await createExchange();
    await completeExchangeJoin(
        postAcceptanceCreatorBinding,
        'creator-post-acceptance-role-reject',
    );
    let postAcceptanceCreatorError = null;
    try {
        await postAcceptanceCreatorBinding.creator.onTransportRejection({
            type: 'mlsrejected',
            commit_ref: postAcceptanceCreatorBinding.commit.commit_ref,
            reason: 'not_group_creator',
            retry_after_secs: 0,
        });
    } catch (err) {
        postAcceptanceCreatorError = err;
    }
    assert(
        postAcceptanceCreatorError?.mlsFatalState === true
        && postAcceptanceCreatorBinding.creator.state === 'desynced'
        && postAcceptanceCreatorBinding.creator.group === null
        && postAcceptanceCreatorBinding.creator._pendingCommit === null,
        'creator-binding rejection is terminal even after Commit acceptance',
    );

    const rejectedWelcome = await createExchange();
    await completeExchangeJoin(rejectedWelcome, 'creator-welcome-reject');
    const welcomeRejectionHandled =
        await rejectedWelcome.creator.onTransportRejection({
            type: 'mlsrejected',
            commit_ref: rejectedWelcome.commit.commit_ref,
            reason: 'welcome_not_correlated',
            retry_after_secs: 0,
        });
    assert(welcomeRejectionHandled
        && rejectedWelcome.creator._pendingCommit?.kind === 'remove'
        && rejectedWelcome.creatorEvents.some((event) =>
            event.kind === 'error'
                && event.reason.includes('unreachable leaf')),
    'permanently rejected post-acceptance Welcome stages a compensating Remove');
    const compensatingRemove =
        rejectedWelcome.creator._pendingCommit.commitEnvelope;
    await echoPendingCommit(rejectedWelcome.creator, compensatingRemove);
    assert(!rejectedWelcome.creator._leafBySenderId.has('joiner-1'),
        'accepted Add with permanently rejected Welcome cannot leave a phantom member');

    const failedWelcomeHandoff = await createExchange({
        creatorSend: (envelope) =>
            envelope.wire_format !== WireFormat.MLS_WELCOME,
    });
    assert(failedWelcomeHandoff.creator._pendingCommit?.kind === 'remove'
        && failedWelcomeHandoff.creator._acceptedWelcomeByCommit.size === 0
        && failedWelcomeHandoff.creator._leafBySenderId.get('joiner-1') === 1,
    'failed Welcome transport handoff immediately stages a compensating Remove');
    const failedHandoffRemove =
        failedWelcomeHandoff.creator._pendingCommit.commitEnvelope;
    await echoPendingCommit(
        failedWelcomeHandoff.creator, failedHandoffRemove,
    );
    assert(!failedWelcomeHandoff.creator._leafBySenderId.has('joiner-1'),
        'failed Welcome handoff cannot leave a permanently unreachable member');

    // KeyPackages are one-shot beyond the lifetime of the leaf they admitted.
    // Removing that leaf must not make the old init key eligible for another
    // Welcome, even when the former client still knows the invite PSK and can
    // produce a fresh bootstrap proof for a new relay route.
    const reusedKeyPackagePsk = new Uint8Array(32).fill(0x62);
    const reusedKeyPackage = await createExchange({
        pskSecret: reusedKeyPackagePsk,
    });
    await completeExchangeJoin(reusedKeyPackage, 'creator-kp-once');
    const originalKeyPackageEnvelope = reusedKeyPackage.joinerOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_KEY_PACKAGE,
    );
    const originalKeyPackageBytes = global.MLS.Codec.base64UrlToBytes(
        originalKeyPackageEnvelope.payload,
    );
    const consumedKeyPackageRef = reusedKeyPackage.commit.key_package_ref;
    assert(reusedKeyPackage.creator._consumedKeyPackageRefs.has(
        consumedKeyPackageRef,
    ), 'accepted Add records its KeyPackageRef as permanently consumed');
    await reusedKeyPackage.creator.removeMemberBySenderId('joiner-1');
    const keyPackageRemoveCommit = reusedKeyPackage.creatorOut
        .filter((envelope) =>
            envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE)
        .at(-1);
    await echoPendingCommit(reusedKeyPackage.creator, keyPackageRemoveCommit);
    const epochAfterKeyPackageRemove = reusedKeyPackage.creator.group.epoch;
    const replaySenderId = 'joiner-replayed-keypackage';
    const replayBootstrapProof = await bootstrapProofForSender({
        pskSecret: reusedKeyPackagePsk,
        groupId: reusedKeyPackage.creator.bootstrapPins.groupId,
        creatorKeyHash:
            reusedKeyPackage.creator.bootstrapPins.creatorKeyHash,
        senderId: replaySenderId,
        keyPackageBytes: originalKeyPackageBytes,
    });
    let reusedKeyPackageError = null;
    try {
        await reusedKeyPackage.creator.onRelayEnvelope({
            ...originalKeyPackageEnvelope,
            bootstrap_proof: replayBootstrapProof,
            sender_id: replaySenderId,
        });
    } catch (err) {
        reusedKeyPackageError = err;
    }
    assert(reusedKeyPackageError?.mlsControlRejected === true
        && reusedKeyPackageError.message.includes('already consumed')
        && reusedKeyPackage.creator.group.epoch
            === epochAfterKeyPackageRemove
        && reusedKeyPackage.creator._pendingCommit === null,
    'old KeyPackage is rejected after Remove without advancing the epoch');

    const departedCountBefore =
        reusedKeyPackage.creator._departedSenderIds.size;
    for (let index = 0; index < 256; index += 1) {
        await reusedKeyPackage.creator.removeMemberBySenderId(
            `never-admitted-${index}`,
        );
    }
    assert(reusedKeyPackage.creator._departedSenderIds.size
        === departedCountBefore,
    'UserLeft for never-admitted routes does not grow departure tombstones');

    // Unexpected local failures are retryable from the unchanged ordered
    // cursor. Deterministic malformed controls remain consumable rejections.
    const welcomeRetry = await createExchange();
    await welcomeRetry.joiner.onRelayEnvelope({
        ...welcomeRetry.commit,
        sender_id: 'creator-welcome-retry',
    });
    const welcomeCandidateCount =
        welcomeRetry.joiner._pendingWelcomeCommits.size;
    const originalRosterBuilder =
        welcomeRetry.joiner._authenticatedRosterEvent.bind(
            welcomeRetry.joiner,
        );
    let failRosterOnce = true;
    welcomeRetry.joiner._authenticatedRosterEvent = async (...args) => {
        if (failRosterOnce) {
            failRosterOnce = false;
            throw new Error('forced one-shot roster digest failure');
        }
        return originalRosterBuilder(...args);
    };
    let welcomeRetryError = null;
    try {
        await welcomeRetry.joiner.onRelayEnvelope({
            ...welcomeRetry.welcome,
            sender_id: 'creator-welcome-retry',
        });
    } catch (err) {
        welcomeRetryError = err;
    }
    assert(welcomeRetryError?.mlsRetryControl === true
        && welcomeRetry.joiner.state === 'awaiting-welcome'
        && welcomeRetry.joiner._pendingWelcomeCommits.size
            === welcomeCandidateCount,
    'one-shot Welcome platform failure requests replay and preserves correlation state');
    welcomeRetry.joiner._authenticatedRosterEvent = originalRosterBuilder;
    await welcomeRetry.joiner.onRelayEnvelope({
        ...welcomeRetry.welcome,
        sender_id: 'creator-welcome-retry',
    });
    assert(welcomeRetry.joiner.state === 'joined',
        'replayed Welcome succeeds after transient local failure clears');

    const pendingCommitRetry = await createExchange({
        acceptCommit: false,
    });
    const pendingCommitLiveBefore = captureLiveGroup(
        pendingCommitRetry.creator,
    );
    const pendingCommitCandidate =
        pendingCommitRetry.creator._pendingCommit;
    const originalCreatorRosterBuilder =
        pendingCommitRetry.creator._authenticatedRosterEvent.bind(
            pendingCommitRetry.creator,
        );
    let failCreatorRosterOnce = true;
    pendingCommitRetry.creator._authenticatedRosterEvent =
        async (...args) => {
            if (failCreatorRosterOnce) {
                failCreatorRosterOnce = false;
                throw new Error('forced creator roster platform failure');
            }
            return originalCreatorRosterBuilder(...args);
        };
    let pendingCommitRetryError = null;
    try {
        await echoPendingCommit(
            pendingCommitRetry.creator,
            pendingCommitRetry.commit,
            'creator-self',
        );
    } catch (err) {
        pendingCommitRetryError = err;
    }
    assert(pendingCommitRetryError?.mlsRetryControl === true
        && pendingCommitRetry.creator._pendingCommit
            === pendingCommitCandidate
        && pendingCommitCandidate.accepting === false
        && liveGroupMatches(
            pendingCommitRetry.creator, pendingCommitLiveBefore,
        ),
    'creator Commit roster failure remains retryable without installing candidate state');
    pendingCommitRetry.creator._authenticatedRosterEvent =
        originalCreatorRosterBuilder;
    await echoPendingCommit(
        pendingCommitRetry.creator,
        pendingCommitRetry.commit,
        'creator-self',
    );
    assert(pendingCommitRetry.creator.group.epoch === 1n
        && pendingCommitRetry.creator._pendingCommit === null,
    'replayed exact creator Commit installs once after transient roster failure');

    const addConstructionOut = [];
    const addConstructionCreator = new MLSSession({
        role: 'creator',
        send: (envelope) => addConstructionOut.push(envelope),
        onEvent: () => {},
        pskSecret: DEFAULT_PSK,
        relaySenderId: 'creator-add-retry',
    });
    await addConstructionCreator.start();
    const addConstructionPins = addConstructionCreator.bootstrapPins;
    const addConstructionJoinerOut = [];
    const addConstructionJoiner = new MLSSession({
        role: 'joiner',
        send: (envelope) => addConstructionJoinerOut.push(envelope),
        onEvent: () => {},
        pskSecret: DEFAULT_PSK,
        expectedGroupId: addConstructionPins.groupId,
        expectedCreatorKeyHash: addConstructionPins.creatorKeyHash,
        relaySenderId: 'joiner-add-retry',
    });
    await addConstructionJoiner.start();
    const addConstructionKeyPackage = addConstructionJoinerOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_KEY_PACKAGE,
    );
    const originalForkForAdd =
        addConstructionCreator.group.forkForPendingCommit.bind(
            addConstructionCreator.group,
        );
    let failAddConstructionOnce = true;
    addConstructionCreator.group.forkForPendingCommit = () => {
        const candidate = originalForkForAdd();
        if (failAddConstructionOnce) {
            failAddConstructionOnce = false;
            candidate.commitAddMember = async () => {
                throw new Error('forced Add construction platform failure');
            };
        }
        return candidate;
    };
    let addConstructionRetryError = null;
    try {
        await addConstructionCreator.onRelayEnvelope({
            ...addConstructionKeyPackage,
            sender_id: 'joiner-add-retry',
        });
    } catch (err) {
        addConstructionRetryError = err;
    }
    assert(addConstructionRetryError?.mlsRetryControl === true
        && addConstructionCreator.group.epoch === 0n
        && addConstructionCreator._pendingCommit === null
        && addConstructionCreator._deferredKeyPackages.size === 0,
    'transient Add construction failure leaves KeyPackage control unconsumed for replay');
    addConstructionCreator.group.forkForPendingCommit =
        originalForkForAdd;
    await addConstructionCreator.onRelayEnvelope({
        ...addConstructionKeyPackage,
        sender_id: 'joiner-add-retry',
    });
    assert(addConstructionCreator._pendingCommit?.kind === 'add',
        'replayed KeyPackage stages Add after transient construction failure clears');

    const proposalRetry = await createExchange();
    await completeExchangeJoin(proposalRetry, 'creator-proposal-retry');
    const proposalRetryOutBefore = proposalRetry.joinerOut.length;
    await proposalRetry.joiner.proposeUpdate();
    const retryProposalEnvelope = proposalRetry.joinerOut
        .slice(proposalRetryOutBefore)
        .find((envelope) =>
            envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    const originalVerifyProposal =
        proposalRetry.creator.group.verifyUpdateProposal.bind(
            proposalRetry.creator.group,
        );
    let failProposalVerifyOnce = true;
    proposalRetry.creator.group.verifyUpdateProposal = async (...args) => {
        if (failProposalVerifyOnce) {
            failProposalVerifyOnce = false;
            throw new Error('forced one-shot verification platform failure');
        }
        return originalVerifyProposal(...args);
    };
    let proposalRetryError = null;
    try {
        await proposalRetry.creator.onRelayEnvelope({
            ...retryProposalEnvelope,
            sender_id: 'joiner-1',
        });
    } catch (err) {
        proposalRetryError = err;
    }
    assert(proposalRetryError?.mlsRetryControl === true
        && proposalRetry.creator._proposalStore.size === 0,
    'one-shot Proposal verification failure leaves store unchanged for replay');
    proposalRetry.creator.group.verifyUpdateProposal =
        originalVerifyProposal;
    await proposalRetry.creator.onRelayEnvelope({
        ...retryProposalEnvelope,
        sender_id: 'joiner-1',
    });
    assert(proposalRetry.creator._proposalStore.size === 1,
        'replayed authenticated Proposal succeeds after transient failure clears');

    // app.js reports userleft without awaiting the Remove promise. If that
    // races an already-pending local Commit, retain the revocation request
    // and stage it immediately after the first Commit is accepted.
    const removalRace = await createExchange();
    const removalRaceOutBefore = removalRace.creatorOut.length;
    await removalRace.creator.commitUpdate();
    const racingUpdate = removalRace.creatorOut
        .slice(removalRaceOutBefore)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    await removalRace.creator.removeMemberBySenderId('joiner-1');
    assert(removalRace.creator._deferredRemovals.has('joiner-1'),
        'Remove racing a PendingCommit is retained rather than dropped');
    await echoPendingCommit(removalRace.creator, racingUpdate);
    const racingPublicMessages = removalRace.creatorOut
        .slice(removalRaceOutBefore)
        .filter((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    const deferredRemoveCommit = racingPublicMessages[1];
    assert(Boolean(deferredRemoveCommit)
        && removalRace.creator._pendingCommit?.kind === 'remove',
    'deferred Remove is staged after preceding Commit acceptance');
    await echoPendingCommit(removalRace.creator, deferredRemoveCommit);
    assert(!removalRace.creator._leafBySenderId.has('joiner-1'),
        'deferred Remove applies after its own relay echo');

    // Add acceptance and final departure share one relay order. Observing
    // UserLeft while the Add remains unaccepted proves its KeyPackageRef was
    // discarded before the Commit could be sequenced, so a later manual echo
    // is impossible. Abort and erase the isolated candidate, cancel the exact
    // queued transport envelope, and leave the live Group unchanged.
    const cancelledPendingAddControls = [];
    const pendingAddDeparture = await createExchange({
        acceptCommit: false,
        creatorCancelPendingControl: (envelope) => {
            cancelledPendingAddControls.push(envelope);
            return true;
        },
    });
    const pendingAddCandidate =
        pendingAddDeparture.creator._pendingCommit.candidateGroup;
    const pendingAddCandidateSecrets =
        collectGroupSecretRefs(pendingAddCandidate);
    await pendingAddDeparture.creator.removeMemberBySenderId('joiner-1');
    assert(pendingAddDeparture.creator._pendingCommit === null
        && liveGroupMatches(
            pendingAddDeparture.creator, pendingAddDeparture.beforeAdd,
        )
        && pendingAddDeparture.creator.state === 'awaiting-keypackage'
        && !pendingAddDeparture.creator._leafBySenderId.has('joiner-1')
        && !pendingAddDeparture.creator._departedSenderIds.has('joiner-1')
        && !pendingAddDeparture.creator._deferredRemovals.has('joiner-1')
        && !pendingAddDeparture.creator._deferredKeyPackages.has('joiner-1'),
    'ordered departure aborts Pending Add without mutating live MLS state');
    assert(cancelledPendingAddControls.length === 1
        && cancelledPendingAddControls[0] === pendingAddDeparture.commit
        && !pendingAddDeparture.creatorOut.some(
            (envelope) => envelope.wire_format === WireFormat.MLS_WELCOME,
        ),
    'Pending Add departure cancels the exact Commit and never emits Welcome');
    assert(Object.keys(pendingAddCandidate.epochSecrets).length === 0
        && pendingAddCandidate._chainStates.size === 0
        && pendingAddCandidate._prevEpoch === null
        && pendingAddCandidateSecrets.every(
            (bytes) => bytes.every((byte) => byte === 0),
        ),
    'Pending Add departure erases all speculative candidate secrets');

    // Local Remove construction failure must not consume the lifecycle
    // request. It remains retryable across the operation mutex / reconnect
    // sync boundary and succeeds once the transient failure clears.
    const retryRemoval = await createExchange();
    const originalForkForRemoval =
        retryRemoval.creator.group.forkForPendingCommit.bind(
            retryRemoval.creator.group,
        );
    retryRemoval.creator.group.forkForPendingCommit = () => {
        throw new Error('forced transient Remove construction failure');
    };
    let retryRemovalError = '';
    try {
        await retryRemoval.creator.removeMemberBySenderId('joiner-1');
    } catch (err) {
        retryRemovalError = err.message;
    }
    assert(retryRemovalError.includes('forced transient')
        && retryRemoval.creator._departedSenderIds.has('joiner-1')
        && retryRemoval.creator._deferredRemovals.has('joiner-1')
        && retryRemoval.creator._leafBySenderId.get('joiner-1') === 1
        && retryRemoval.creator._pendingCommit === null,
    'failed Remove construction retains tombstone and rejects lifecycle handling');
    retryRemoval.creator.group.forkForPendingCommit = originalForkForRemoval;
    await retryRemoval.creator.flushDeferredMembershipChanges();
    const retriedRemove = retryRemoval.creatorOut
        .filter((envelope) =>
            envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE)
        .at(-1);
    assert(Boolean(retriedRemove)
        && retryRemoval.creator._pendingCommit?.kind === 'remove',
    'replay-sync flush retries the retained Remove after transient failure');
    await echoPendingCommit(retryRemoval.creator, retriedRemove);
    assert(!retryRemoval.creator._leafBySenderId.has('joiner-1'),
        'retried lifecycle Remove applies after its acceptance echo');

    // A transport handoff failure must not install the candidate Remove or
    // lose the revocation request. The same lifecycle change remains
    // retryable after the transport becomes writable again.
    let rejectRemoveHandoff = false;
    const failedRemoveHandoff = await createExchange({
        creatorSend: (envelope) => !(
            rejectRemoveHandoff
            && envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE
        ),
    });
    const beforeFailedRemove = captureLiveGroup(
        failedRemoveHandoff.creator,
    );
    rejectRemoveHandoff = true;
    let failedRemoveError = null;
    try {
        await failedRemoveHandoff.creator.removeMemberBySenderId('joiner-1');
    } catch (err) {
        failedRemoveError = err;
    }
    assert(failedRemoveError?.mlsRetryControl === true
        && liveGroupMatches(
            failedRemoveHandoff.creator, beforeFailedRemove,
        )
        && failedRemoveHandoff.creator._pendingCommit === null
        && failedRemoveHandoff.creator._leafBySenderId.get('joiner-1') === 1
        && failedRemoveHandoff.creator._departedSenderIds.has('joiner-1')
        && failedRemoveHandoff.creator._deferredRemovals.has('joiner-1'),
    'failed Remove transport handoff leaves MLS state unchanged and retains revocation');
    rejectRemoveHandoff = false;
    await failedRemoveHandoff.creator.flushDeferredMembershipChanges();
    const recoveredRemove = failedRemoveHandoff.creatorOut
        .filter((envelope) =>
            envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE)
        .at(-1);
    assert(failedRemoveHandoff.creator._pendingCommit?.kind === 'remove',
    'retained Remove is staged again after transport recovery');
    await echoPendingCommit(
        failedRemoveHandoff.creator, recoveredRemove,
    );
    assert(!failedRemoveHandoff.creator._leafBySenderId.has('joiner-1')
        && !failedRemoveHandoff.creator._deferredRemovals.has('joiner-1'),
    'retried Remove applies only after its exact relay acceptance echo');

    const poisonExchange = await createExchange({ acceptCommit: false });
    const poisonA = await mutatePreWelcomeCandidate(
        poisonExchange.commit, 0x01,
    );
    const poisonB = await mutatePreWelcomeCandidate(
        poisonExchange.commit, 0x02,
    );
    await poisonExchange.joiner.onRelayEnvelope({
        ...poisonA, sender_id: 'attacker-route',
    });
    await poisonExchange.joiner.onRelayEnvelope({
        ...poisonB, sender_id: 'attacker-route',
    });
    assert(poisonExchange.joiner._pendingWelcomeCommits.size === 1
        && poisonExchange.joiner._pendingWelcomeCommitBySender
            .get('attacker-route') === poisonB.commit_ref,
    'one relay sender can occupy only one pre-Welcome candidate slot');
    await poisonExchange.joiner.onRelayEnvelope({
        ...poisonExchange.commit, sender_id: 'creator-route',
    });
    assert(poisonExchange.joiner._pendingWelcomeCommits.size === 2
        && poisonExchange.joiner._pendingWelcomeCommits
            .has(poisonExchange.commit.commit_ref),
    'attacker candidate replacement cannot starve the creator candidate');

    const proposalQuotaExchange = await createExchange();
    await completeExchangeJoin(proposalQuotaExchange, 'creator-quota');
    const quotaReferenceKeys = [];
    for (let index = 0; index < 2; index += 1) {
        const before = proposalQuotaExchange.joinerOut.length;
        await proposalQuotaExchange.joiner.proposeUpdate();
        const proposal = proposalQuotaExchange.joinerOut
            .slice(before)
            .find((envelope) =>
                envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
        quotaReferenceKeys.push(
            proposalQuotaExchange.joiner._pendingSelfUpdate.referenceKey,
        );
        await proposalQuotaExchange.creator.onRelayEnvelope({
            ...proposal,
            sender_id: 'joiner-1',
        });
    }
    const localQuotaOutBefore = proposalQuotaExchange.joinerOut.length;
    const localQuotaPendingBefore =
        proposalQuotaExchange.joiner._pendingSelfUpdate;
    await proposalQuotaExchange.joiner.proposeUpdate();
    assert(proposalQuotaExchange.creator._proposalStore.size === 2
        && proposalQuotaExchange.joiner._proposalStore.size === 2
        && proposalQuotaExchange.creator._proposalRefsBySender
            .get(1).length === 2
        && proposalQuotaExchange.joinerOut.length === localQuotaOutBefore
        && proposalQuotaExchange.joiner._pendingSelfUpdate
            === localQuotaPendingBefore,
    'honest member rejects a third Proposal without changing retained state');
    const maliciousThird =
        await proposalQuotaExchange.joiner.group.proposeUpdate();
    const maliciousThirdReferenceKey =
        global.MLS.Group.proposalReferenceKey(maliciousThird.reference);
    let maliciousThirdError = null;
    try {
        await proposalQuotaExchange.creator.onRelayEnvelope({
            ...proposalEnvelope(maliciousThird),
            sender_id: 'joiner-1',
        });
    } catch (err) {
        maliciousThirdError = err;
    }
    assert(proposalQuotaExchange.creator._proposalStore
        .has(quotaReferenceKeys[0])
        && proposalQuotaExchange.creator._proposalStore
            .has(quotaReferenceKeys[1])
        && !proposalQuotaExchange.creator._proposalStore
            .has(maliciousThirdReferenceKey)
        && maliciousThirdError?.mlsControlRejected === true,
    'malicious excess Proposal is rejected without evicting earlier ProposalRefs');

    // A KeyPackageRef is a RefHash with the ciphersuite hash (Nh bytes); a
    // commit_ref is the transport's SHA-256 of the Commit (32 bytes).
    const unrelatedRef = global.MLS.Codec.bytesToBase64Url(
        new Uint8Array(global.MLS.HPKE.Nh).fill(0x5a),
    );
    const unrelatedCommitRef = global.MLS.Codec.bytesToBase64Url(
        new Uint8Array(32).fill(0x5a),
    );
    await exchange.joiner.onRelayEnvelope({
        ...exchange.commit,
        key_package_ref: unrelatedRef,
        sender_id: 'creator-1',
    });
    assert(exchange.joiner._pendingWelcomeCommits.size === 0,
        'Add Commit for another KeyPackage does not occupy the join buffer');

    let badCommitRefError = null;
    try {
        await exchange.joiner.onRelayEnvelope({
            ...exchange.commit,
            commit_ref: unrelatedCommitRef,
            sender_id: 'creator-1',
        });
    } catch (err) {
        badCommitRefError = err;
    }
    assert(badCommitRefError?.mlsControlRejected === true
        && badCommitRefError.message.includes('does not match PublicMessage payload')
        && exchange.joiner._pendingWelcomeCommits.size === 0,
    'mismatched commit_ref is a consumable rejection before buffering');

    const malformedCommitBody = global.MLS.Codec.base64UrlToBytes(
        exchange.commit.payload,
    ).subarray(0, -5);
    let malformedPreWelcomeError = null;
    try {
        await exchange.joiner.onRelayEnvelope({
            ...exchange.commit,
            payload: global.MLS.Codec.bytesToBase64Url(malformedCommitBody),
            sender_id: 'attacker-route',
        });
    } catch (err) {
        malformedPreWelcomeError = err;
    }
    assert(malformedPreWelcomeError?.mlsControlRejected === true
        && malformedPreWelcomeError.message.includes(
            'malformed pre-Welcome PublicMessage',
        )
        && exchange.joiner._pendingWelcomeCommits.size === 0,
    'malformed pre-Welcome control is rejected without becoming replay-blocking');

    await exchange.joiner.onRelayEnvelope({
        ...exchange.commit,
        sender_id: 'creator-1',
    });
    assert(exchange.joiner._pendingWelcomeCommits.size === 1,
        'matching Add Commit is buffered by commit_ref');
    await exchange.joiner.onRelayEnvelope({
        ...exchange.welcome,
        key_package_ref: unrelatedRef,
        sender_id: 'creator-1',
    });
    assert(exchange.joiner.state === 'awaiting-welcome'
        && exchange.joiner._pendingWelcomeCommits.size === 1,
    'unrelated Welcome neither joins nor consumes matching Commit');

    let wrongWelcomeRefError = null;
    try {
        await exchange.joiner.onRelayEnvelope({
            ...exchange.welcome,
            commit_ref: unrelatedCommitRef,
            sender_id: 'creator-1',
        });
    } catch (err) {
        wrongWelcomeRefError = err;
    }
    assert(wrongWelcomeRefError?.mlsControlRejected === true
        && wrongWelcomeRefError.message.includes(
            'without its matching buffered Commit',
        )
        && exchange.joiner._pendingWelcomeCommits.size === 1,
    'Welcome with wrong commit_ref is consumably rejected without consuming candidate');

    // The GroupInfo epoch must be the direct successor of the exact buffered
    // Commit epoch. Exercise the fail-closed join boundary and then restore
    // the test fixture to prove that a rejected attempt did not consume it.
    const correlatedCandidate = exchange.joiner._pendingWelcomeCommits
        .get(exchange.commit.commit_ref);
    const correlatedEpoch = correlatedCandidate.epoch;
    correlatedCandidate.epoch += 1n;
    let skippedEpochError = '';
    try {
        await exchange.joiner.onRelayEnvelope({
            ...exchange.welcome,
            sender_id: 'creator-1',
        });
    } catch (err) {
        skippedEpochError = err.message;
    }
    assert(skippedEpochError.includes(
        'Welcome epoch does not immediately follow correlated Commit epoch',
    ) && exchange.joiner.state === 'awaiting-welcome'
        && exchange.joiner.group === null
        && exchange.joiner._pendingWelcomeCommits.size === 1,
    'Welcome with a non-successor epoch is rejected without consuming candidate');
    correlatedCandidate.epoch = correlatedEpoch;

    const consumedBootstrapBundle = exchange.joiner.keyPackageBundle;
    const consumedKeyPackageRefBytes = exchange.joiner._keyPackageRefBytes;
    await exchange.joiner.onRelayEnvelope({
        ...exchange.welcome,
        sender_id: 'creator-1',
    });

    assert(exchange.joiner.state === 'joined', 'joiner reaches joined state');
    assert(exchange.joiner._pendingWelcomeCommits.size === 0,
        'successful join clears obsolete Welcome correlation state');
    assert(exchange.joiner.keyPackageBundle === null
        && exchange.joiner._keyPackageRefBytes === null
        && exchange.joiner._keyPackageRef === null
        && consumedKeyPackageRefBytes.every((byte) => byte === 0),
    'successful join releases one-shot init-key bundle and wipes lookup reference');
    assert(consumedBootstrapBundle.initKeyPair.privateKey.extractable === false
        && exchange.joiner.group.identity.signaturePrivateKey.extractable === false
        && exchange.joiner.group.leafKeyPair.privateKey.extractable === false,
    'joined state retains only required non-extractable member key handles');
    assert(exchange.joiner.group.epoch === exchange.creator.group.epoch,
        'creator and joiner are in the same epoch');
    assert(equalBytes(
        exchange.joiner.group.epochSecrets.epochAuthenticator,
        exchange.creator.group.epochSecrets.epochAuthenticator,
    ), 'creator and joiner share epoch_authenticator');
    assert(exchange.joinerEvents.some((event) => event.kind === 'joined'),
        'joiner emits authenticated joined event');

    // Visual identity must come exclusively from each authenticated
    // LeafNode.signature_key. Relay sender_id values are routing metadata and
    // may neither name roster entries nor application messages.
    const creatorFingerprint = await signatureKeyFingerprint(
        exchange.joiner.group, 0,
    );
    const joinerFingerprint = await signatureKeyFingerprint(
        exchange.joiner.group, 1,
    );
    const creatorRoster = latestRoster(exchange.creatorEvents);
    const joinerRoster = latestRoster(exchange.joinerEvents);
    assert(creatorRoster && joinerRoster
        && creatorRoster.members.length === 2
        && joinerRoster.members.length === 2,
    'creator and joiner emit complete authenticated two-member rosters');
    assert(creatorRoster.members.map((member) => member.fingerprint).join(',')
        === joinerRoster.members.map((member) => member.fingerprint).join(',')
        && creatorRoster.members[0].fingerprint === creatorFingerprint
        && creatorRoster.members[1].fingerprint === joinerFingerprint,
    'all members derive the same roster identities from MLS signature keys');
    assert(creatorRoster.members.every((member) => member.senderId === undefined
        && /^[0-9a-f]{64}$/.test(member.fingerprint)
        && /^[0-9a-f]{4}( [0-9a-f]{4}){4}$/.test(member.shortFingerprint)
        && member.displayName.includes(member.shortFingerprint)),
    'authenticated roster contains full/80-bit fingerprints and no relay identity');
    assert(creatorRoster.members.find((member) => member.isSelf).leafIndex === 0
        && joinerRoster.members.find((member) => member.isSelf).leafIndex === 1,
    'each roster marks its own authenticated leaf');

    const creatorOutBeforeIdentityMessage = exchange.creatorOut.length;
    const joinerEventsBeforeIdentityMessage = exchange.joinerEvents.length;
    await exchange.creator.sendMessage('identity is the MLS key');
    const identityMessage = exchange.creatorOut
        .slice(creatorOutBeforeIdentityMessage)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PRIVATE_MESSAGE);
    await exchange.joiner.onRelayEnvelope({
        ...identityMessage,
        // Model a relay changing the route label after it supplied
        // "creator-1" on the correlated Commit + Welcome.
        sender_id: 'relay-chosen-fake-name',
    });
    const authenticatedMessage = exchange.joinerEvents
        .slice(joinerEventsBeforeIdentityMessage)
        .find((event) => event.kind === 'message');
    assert(authenticatedMessage
        && authenticatedMessage.senderIdentity.fingerprint === creatorFingerprint
        && authenticatedMessage.senderIdentity.displayName
            === joinerRoster.members[0].displayName,
    'application event identity is derived from the signature-verified leaf key');
    assert(authenticatedMessage.senderId === undefined
        && !authenticatedMessage.senderIdentity.displayName.includes('creator-1')
        && !authenticatedMessage.senderIdentity.displayName
            .includes('relay-chosen-fake-name'),
    'relay sender_id cannot enter the displayed application identity');
    assert(authenticatedMessage.attributionWarning === true,
        'relay route relabeling is surfaced without changing key identity');

    // Exercise the steady-state browser path after the Welcome.  This is
    // intentionally routed through MLSSession.onRelayEnvelope: Group-level
    // tests do not cover the PublicMessage body parser used for dispatch.
    const epochBeforeCreatorUpdate = exchange.creator.group.epoch;
    const stateBeforeCreatorUpdate = captureLiveGroup(exchange.creator);
    const creatorOutBeforeUpdate = exchange.creatorOut.length;
    await exchange.creator.commitUpdate();
    const creatorUpdateCommit = exchange.creatorOut
        .slice(creatorOutBeforeUpdate)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    assert(Boolean(creatorUpdateCommit),
        'creator emits a steady-state Update Commit after join');
    assert(exchange.creator.group.epoch === epochBeforeCreatorUpdate,
        'steady-state Update remains pending before its relay echo');
    assert(liveGroupMatches(exchange.creator, stateBeforeCreatorUpdate),
        'pending steady-state Update leaves live tree and secrets unchanged');

    // A peer may send under the old epoch while our Commit is in flight.
    // Queue it without touching the live receive ratchet; once the Commit is
    // accepted, the candidate's previous-epoch grace context decrypts it.
    const joinerOutBeforeInFlight = exchange.joinerOut.length;
    const creatorEventsBeforeInFlight = exchange.creatorEvents.length;
    await exchange.joiner.sendMessage('old-epoch in flight');
    const inFlightApplication = exchange.joinerOut
        .slice(joinerOutBeforeInFlight)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PRIVATE_MESSAGE);
    await exchange.creator.onRelayEnvelope({
        ...inFlightApplication,
        sender_id: 'joiner-1',
    });
    assert(exchange.creator._deferredEnvelopes.length === 1
        && !exchange.creatorEvents.slice(creatorEventsBeforeInFlight)
            .some((event) => event.kind === 'message'),
    'peer traffic is deferred without ratchet mutation while Commit is pending');
    await echoPendingCommit(exchange.creator, creatorUpdateCommit);
    assert(exchange.creatorEvents.slice(creatorEventsBeforeInFlight).some(
        (event) => event.kind === 'message' && event.text === 'old-epoch in flight',
    ), 'deferred old-epoch traffic decrypts after atomic Commit acceptance');
    await exchange.joiner.onRelayEnvelope({
        ...creatorUpdateCommit,
        sender_id: 'creator-1',
    });
    assert(exchange.creator.group.epoch === epochBeforeCreatorUpdate + 1n,
        'creator advances for steady-state Update Commit');
    assert(exchange.joiner.group.epoch === exchange.creator.group.epoch,
        'joiner applies steady-state Commit through MLSSession');
    assert(equalBytes(
        exchange.joiner.group.epochSecrets.epochAuthenticator,
        exchange.creator.group.epochSecrets.epochAuthenticator,
    ), 'steady-state Commit keeps creator and joiner epoch state aligned');
    assert(exchange.joinerEvents.some((event) => event.kind === 'commit-applied'),
        'joiner emits commit-applied for post-join Commit');

    // Exercise the Proposal branch of the same router.  The joiner publishes
    // an Update proposal, the creator buffers it, and the next creator Commit
    // folds it in.  Delivering that Commit also verifies that the pending
    // self-update keypair is activated on the joiner.
    const joinerOutBeforeProposal = exchange.joinerOut.length;
    await exchange.joiner.proposeUpdate();
    const updateProposal = exchange.joinerOut
        .slice(joinerOutBeforeProposal)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    assert(Boolean(updateProposal), 'joiner emits a standalone Update proposal');
    assert(exchange.joiner._proposalStore.size === 1
        && exchange.joiner._pendingSelfUpdates.size === 1,
    'proposal author stores authenticated content and its key by ProposalRef');
    const authoredReferenceKey = [...exchange.joiner._proposalStore.keys()][0];
    const authoredProposalEntry = exchange.joiner._proposalStore.get(
        authoredReferenceKey,
    );

    // A valid inner LeafNode signature is not enough to authenticate a
    // standalone proposal. Tampering either outer authenticator must reject
    // the proposal before it reaches the creator's pending-Update buffer.
    const badSignatureProposal = mutateProposalEnvelope(updateProposal, (pm) => {
        pm.auth.signature = Uint8Array.from(pm.auth.signature);
        pm.auth.signature[0] ^= 0x01;
    });
    const signatureEventsBefore = exchange.creatorEvents.length;
    let badSignatureControlError = null;
    try {
        await exchange.creator.onRelayEnvelope({
            ...badSignatureProposal,
            sender_id: 'joiner-1',
        });
    } catch (err) {
        badSignatureControlError = err;
    }
    const signatureError = exchange.creatorEvents
        .slice(signatureEventsBefore)
        .find((event) => event.kind === 'error');
    assert(
        Boolean(signatureError)
            && badSignatureControlError?.mlsControlRejected === true
            && signatureError.reason.includes('FramedContent signature invalid'),
        'tampered Update FramedContent signature is rejected',
        signatureError ? signatureError.reason : 'no error event',
    );
    assert(exchange.creator._pendingUpdateProposals.size === 0,
        'signature-invalid Update is never buffered');

    const badMembershipProposal = mutateProposalEnvelope(updateProposal, (pm) => {
        pm.membershipTag = Uint8Array.from(pm.membershipTag);
        pm.membershipTag[0] ^= 0x01;
    });
    const membershipEventsBefore = exchange.creatorEvents.length;
    let badMembershipControlError = null;
    try {
        await exchange.creator.onRelayEnvelope({
            ...badMembershipProposal,
            sender_id: 'joiner-1',
        });
    } catch (err) {
        badMembershipControlError = err;
    }
    const membershipError = exchange.creatorEvents
        .slice(membershipEventsBefore)
        .find((event) => event.kind === 'error');
    assert(
        Boolean(membershipError)
            && badMembershipControlError?.mlsControlRejected === true
            && membershipError.reason.includes('membership_tag invalid'),
        'tampered Update membership_tag is rejected',
        membershipError ? membershipError.reason : 'no error event',
    );
    assert(exchange.creator._pendingUpdateProposals.size === 0,
        'membership-invalid Update is never buffered');

    // Even a completely re-signed proposal is invalid if it does not rotate
    // the sender's leaf key or if it collides with another live tree key.
    const joinerCurrentLeaf = global.MLS.RatchetTree.leafFor(
        exchange.joiner.group.ratchetTree,
        exchange.joiner.group.myLeafIndex,
    );
    const reusedLeafKeyProposal = await rewriteAndResignUpdateEnvelope(
        exchange.joiner,
        updateProposal,
        (leaf) => {
            leaf.encryptionKey = Uint8Array.from(joinerCurrentLeaf.encryptionKey);
        },
    );
    const reusedKeyEventsBefore = exchange.creatorEvents.length;
    let reusedKeyControlError = null;
    try {
        await exchange.creator.onRelayEnvelope({
            ...reusedLeafKeyProposal,
            sender_id: 'joiner-1',
        });
    } catch (err) {
        reusedKeyControlError = err;
    }
    const reusedKeyError = exchange.creatorEvents
        .slice(reusedKeyEventsBefore)
        .find((event) => event.kind === 'error');
    assert(
        Boolean(reusedKeyError)
            && reusedKeyControlError?.mlsControlRejected === true
            && reusedKeyError.reason.includes('must differ from the current leaf'),
        'authenticated Update that reuses current leaf key is rejected',
        reusedKeyError ? reusedKeyError.reason : 'no error event',
    );
    assert(exchange.creator._pendingUpdateProposals.size === 0,
        'non-rotating authenticated Update is never buffered');

    const creatorCurrentLeaf = global.MLS.RatchetTree.leafFor(
        exchange.creator.group.ratchetTree,
        exchange.creator.group.myLeafIndex,
    );
    const collidingLeafKeyProposal = await rewriteAndResignUpdateEnvelope(
        exchange.joiner,
        updateProposal,
        (leaf) => {
            leaf.encryptionKey = Uint8Array.from(creatorCurrentLeaf.encryptionKey);
        },
    );
    const collisionEventsBefore = exchange.creatorEvents.length;
    let collisionControlError = null;
    try {
        await exchange.creator.onRelayEnvelope({
            ...collidingLeafKeyProposal,
            sender_id: 'joiner-1',
        });
    } catch (err) {
        collisionControlError = err;
    }
    const collisionError = exchange.creatorEvents
        .slice(collisionEventsBefore)
        .find((event) => event.kind === 'error');
    assert(
        Boolean(collisionError)
            && collisionControlError?.mlsControlRejected === true
            && collisionError.reason.includes('duplicate encryption_key'),
        'authenticated Update with colliding tree key is rejected',
        collisionError ? collisionError.reason : 'no error event',
    );
    assert(exchange.creator._pendingUpdateProposals.size === 0,
        'key-colliding authenticated Update is never buffered');

    await exchange.creator.onRelayEnvelope({
        ...updateProposal,
        sender_id: 'joiner-1',
    });
    assert(exchange.creatorEvents.some(
        (event) => event.kind === 'update-proposal-received'
            && event.senderLeafIndex === 1,
    ), 'creator parses and buffers member Update proposal through MLSSession');
    assert(exchange.creator._proposalStore.size === 1
        && exchange.creator._proposalStore.has(authoredReferenceKey),
    'creator stores the same authenticated ProposalRef as the author');

    const creatorOutBeforeFold = exchange.creatorOut.length;
    await exchange.creator.commitUpdate();
    const foldedUpdateCommit = exchange.creatorOut
        .slice(creatorOutBeforeFold)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    assert(Boolean(foldedUpdateCommit), 'creator emits Commit containing member Update');
    const foldedUpdatePm = parseCommitEnvelope(foldedUpdateCommit);
    const foldedProposalOrRef = foldedUpdatePm.content.parsed.proposals[0];
    assert(foldedUpdatePm.content.parsed.proposals.length === 1
        && foldedProposalOrRef.type
            === global.MLS.Proposal.ProposalOrRefType.REFERENCE
        && equalBytes(foldedProposalOrRef.reference, authoredProposalEntry.reference),
    'member Update travels in Commit as its AuthenticatedContent ProposalRef');
    assert(exchange.creator._pendingUpdateProposals.size === 1,
        'folded Update stays queued until Commit acceptance');
    await echoPendingCommit(exchange.creator, foldedUpdateCommit);
    assert(exchange.creator._proposalStore.size === 0,
        'creator consumes the old-epoch proposal store only after Commit echo');
    await exchange.joiner.onRelayEnvelope({
        ...foldedUpdateCommit,
        sender_id: 'creator-1',
    });
    assert(exchange.joiner.group.epoch === exchange.creator.group.epoch,
        'joiner applies Commit containing its Update proposal');
    assert(equalBytes(
        exchange.joiner.group.epochSecrets.epochAuthenticator,
        exchange.creator.group.epochSecrets.epochAuthenticator,
    ), 'folded Update keeps creator and joiner epoch state aligned');
    assert(exchange.joiner._pendingSelfUpdate === null,
        'joiner activates and clears pending self-update after Commit');
    assert(exchange.joiner._proposalStore.size === 0
        && exchange.joiner._pendingSelfUpdates.size === 0,
    'accepted referenced Update consumes joiner proposal and private-key stores');

    // The LeafNode signature does not contain the epoch. Replaying this
    // once-valid proposal after the Commit would therefore roll the member
    // back to its previous HPKE key unless the outer PublicMessage epoch and
    // authenticators are checked before buffering.
    const replayEventsBefore = exchange.creatorEvents.length;
    let staleProposalError = null;
    try {
        await exchange.creator.onRelayEnvelope({
            ...updateProposal,
            sender_id: 'joiner-1',
        });
    } catch (err) {
        staleProposalError = err;
    }
    const replayError = exchange.creatorEvents
        .slice(replayEventsBefore)
        .find((event) => event.kind === 'error');
    assert(Boolean(replayError)
        && staleProposalError?.mlsControlRejected === true
        && replayError.reason.includes('wrong epoch'),
        'previous-epoch Update proposal replay is rejected',
        replayError ? replayError.reason : 'no error event');
    assert(exchange.creator._pendingUpdateProposals.size === 0,
        'replayed Update is never buffered');

    const creatorOutBeforeReplayGuard = exchange.creatorOut.length;
    await exchange.creator.commitUpdate();
    const replayGuardCommit = exchange.creatorOut
        .slice(creatorOutBeforeReplayGuard)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    const replayGuardPm = parseCommitEnvelope(replayGuardCommit);
    assert(replayGuardPm.content.parsed.proposals.length === 0,
        'next Commit does not include the rejected replay');

    // A malicious creator can sign a fresh Commit around arbitrary proposal
    // bytes. Once the previous Commit consumed the proposal store, the old
    // reference is unknown and cannot be reused.
    const staleReferencedCommit = await rewriteCommitEnvelopeProposalList(
        exchange.creator,
        replayGuardCommit,
        [{
            type: global.MLS.Proposal.ProposalOrRefType.REFERENCE,
            reference: Uint8Array.from(authoredProposalEntry.reference),
        }],
    );
    const joinerBeforeUnknownReference = captureLiveGroup(exchange.joiner);
    let unknownReferenceError = null;
    try {
        await exchange.joiner.group.processCommit(
            wrapPublicEnvelope(staleReferencedCommit),
            { proposalStore: exchange.joiner._proposalStore },
        );
    } catch (err) {
        unknownReferenceError = err;
    }
    assert(Boolean(unknownReferenceError)
        && unknownReferenceError.message.includes('unknown ProposalRef'),
    'consumed ProposalRef is one-shot and rejected as unknown');
    assert(liveGroupMatches(exchange.joiner, joinerBeforeUnknownReference)
        && exchange.joiner._proposalStore.size === 0,
    'unknown ProposalRef rejection leaves all recipient state unchanged');

    // Reinsert the old authenticated message to model a stale/corrupt local
    // cache and prove that processCommit re-verifies its original epoch
    // instead of trusting store metadata or only the inner LeafNode signature.
    exchange.joiner._proposalStore.set(
        authoredReferenceKey, authoredProposalEntry,
    );
    const joinerBeforeStaleReference = captureLiveGroup(exchange.joiner);
    let staleReferenceError = null;
    try {
        await exchange.joiner.group.processCommit(
            wrapPublicEnvelope(staleReferencedCommit),
            { proposalStore: exchange.joiner._proposalStore },
        );
    } catch (err) {
        staleReferenceError = err;
    }
    assert(Boolean(staleReferenceError)
        && staleReferenceError.message.includes('wrong epoch'),
    'fresh creator-signed Commit cannot replay an old authenticated ProposalRef',
    staleReferenceError ? staleReferenceError.message : 'no error');
    assert(liveGroupMatches(exchange.joiner, joinerBeforeStaleReference)
        && exchange.joiner._proposalStore.get(authoredReferenceKey)
            === authoredProposalEntry,
    'rejected stale ProposalRef leaves MLS and proposal-store state unchanged');

    // Inline Update semantics authenticate the committer, not the member
    // named by the LeafNode signature key. This profile therefore rejects
    // inline member Updates even when the creator re-signs the outer Commit.
    const inlineUpdateCommit = await rewriteCommitEnvelopeProposalList(
        exchange.creator,
        replayGuardCommit,
        [{
            type: global.MLS.Proposal.ProposalOrRefType.PROPOSAL,
            proposal: authoredProposalEntry.proposal,
        }],
    );
    const joinerBeforeInlineUpdate = captureLiveGroup(exchange.joiner);
    let inlineUpdateError = null;
    try {
        await exchange.joiner.group.processCommit(
            wrapPublicEnvelope(inlineUpdateCommit),
            { proposalStore: exchange.joiner._proposalStore },
        );
    } catch (err) {
        inlineUpdateError = err;
    }
    assert(Boolean(inlineUpdateError)
        && inlineUpdateError.message.includes('inline Update proposals are not permitted'),
    'creator-signed inline Update targeting another member is rejected');
    assert(liveGroupMatches(exchange.joiner, joinerBeforeInlineUpdate)
        && exchange.joiner._proposalStore.get(authoredReferenceKey)
            === authoredProposalEntry,
    'rejected inline Update leaves MLS and proposal-store state unchanged');

    // At the orchestrator boundary, the same class of failure has stronger
    // semantics: once creator signature + membership_tag authenticate a
    // sequenced Commit, inability to apply it means the member cannot ACK and
    // continue in the old epoch. The session becomes terminally desynchronised
    // and drops all cryptographic capabilities.
    const fatalExchange = await createExchange();
    await completeExchangeJoin(fatalExchange, 'creator-fatal');
    const fatalOutBefore = fatalExchange.creatorOut.length;
    await fatalExchange.creator.commitUpdate();
    const validFatalBase = fatalExchange.creatorOut
        .slice(fatalOutBefore)
        .find((envelope) =>
            envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    const authenticatedMalformedCommit = await rewriteCommitEnvelope(
        fatalExchange.creator,
        validFatalBase,
        (commit) => ({
            ...commit,
            path: { ...commit.path, nodes: [] },
        }),
    );
    let terminalCommitError = null;
    try {
        await fatalExchange.joiner.onRelayEnvelope({
            ...authenticatedMalformedCommit,
            sender_id: 'creator-1',
        });
    } catch (err) {
        terminalCommitError = err;
    }
    assert(terminalCommitError?.mlsFatalState === true
        && fatalExchange.joiner.state === 'desynced'
        && fatalExchange.joiner.group === null,
    'authenticated creator Commit failure makes MLSSession terminal');
    assert(fatalExchange.joinerEvents.some(
        (event) => event.kind === 'desynced'
            && event.reason.includes('UpdatePath nodes'),
    ), 'terminal Commit failure is surfaced without ACK-compatible success');

    await echoPendingCommit(exchange.creator, replayGuardCommit);
    await exchange.joiner.onRelayEnvelope({
        ...replayGuardCommit,
        sender_id: 'creator-1',
    });
    assert(exchange.joiner.group.epoch === exchange.creator.group.epoch,
        'replay-guard path-only Commit keeps members aligned');
    assert(exchange.joiner._proposalStore.size === 0,
        'accepted path-only Commit consumes all stale old-epoch proposals');

    // Remove follows the same PendingCommit path: keep both the MLS state
    // and sender/leaf routing intact until the exact relay echo arrives.
    await exchange.joiner.proposeUpdate();
    assert(exchange.joiner._proposalStore.size === 1
        && exchange.joiner._pendingSelfUpdates.size === 1,
    'joiner has current-epoch proposal/private-key state to erase on removal');
    const stateBeforeRemove = captureLiveGroup(exchange.creator);
    const creatorOutBeforeRemove = exchange.creatorOut.length;
    await exchange.creator.removeMemberBySenderId('joiner-1');
    const removeCommit = exchange.creatorOut
        .slice(creatorOutBeforeRemove)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    assert(Boolean(removeCommit), 'creator emits a Remove Commit candidate');
    assert(liveGroupMatches(exchange.creator, stateBeforeRemove)
        && exchange.creator._leafBySenderId.get('joiner-1') === 1,
    'unacknowledged Remove preserves MLS state and member routing');

    // An outer signature and membership_tag are necessary but not sufficient
    // for terminal teardown. The removed member must first validate all public
    // UpdatePath/tree structure that it can check without the new path secret.
    // Removing the only other member truncates the full tree to the
    // creator's single leaf (RFC 9420 section 12.1.3), whose direct path is empty:
    // the valid UpdatePath has no nodes, so one extra node is malformed.
    const malformedRemove = await rewriteCommitEnvelope(
        exchange.creator,
        removeCommit,
        (commit) => ({
            ...commit,
            path: {
                ...commit.path,
                nodes: [...commit.path.nodes, {
                    encryptionKey: commit.path.leafNode.encryptionKey,
                    encryptedPathSecret: [],
                }],
            },
        }),
    );
    const joinerBeforeMalformedRemove = captureLiveGroup(exchange.joiner);
    let malformedRemoveError = null;
    try {
        await exchange.joiner.group.processCommit(
            wrapPublicEnvelope(malformedRemove),
            {
                pendingSelfUpdate: exchange.joiner._pendingSelfUpdate
                    ? exchange.joiner._pendingSelfUpdate.keyPair : null,
                pendingSelfUpdates: exchange.joiner._pendingSelfUpdates,
                proposalStore: exchange.joiner._proposalStore,
            },
        );
    } catch (err) {
        malformedRemoveError = err;
    }
    assert(Boolean(malformedRemoveError)
        && malformedRemoveError.message.includes('UpdatePath nodes')
        && exchange.joiner.state === 'joined'
        && liveGroupMatches(exchange.joiner, joinerBeforeMalformedRemove),
    'creator-authenticated malformed Remove is rejected without teardown');

    const removedGroup = exchange.joiner.group;
    const removedSecretRefs = collectGroupSecretRefs(removedGroup);
    const removedSessionPsk = exchange.joiner.pskSecret;
    exchange.joiner._deferredEnvelopes.push({ type: 'test-deferred' });
    exchange.joiner._deferredRemovals.add('test-deferred-member');
    await echoPendingCommit(exchange.creator, removeCommit);
    assert(exchange.creator.group.epoch === stateBeforeRemove.epoch + 1n
        && !exchange.creator._leafBySenderId.has('joiner-1')
        && !exchange.creator._senderIdByLeaf.has(1),
    'Remove applies atomically and clears routing only after Commit echo');
    const rosterAfterRemove = latestRoster(exchange.creatorEvents);
    assert(rosterAfterRemove.members.length === 1
        && rosterAfterRemove.members[0].fingerprint === creatorFingerprint,
    'authenticated roster removes a member only after accepted Remove');

    const validRemoveEventsBefore = exchange.joinerEvents.length;
    await exchange.joiner.onRelayEnvelope({
        ...removeCommit,
        sender_id: 'creator-1',
    });
    const removalEvents = exchange.joinerEvents.slice(validRemoveEventsBefore);
    const terminalRemoval = removalEvents.find((event) => event.kind === 'removed');
    assert(Boolean(terminalRemoval)
        && terminalRemoval.removedLeafIndex === 1
        && terminalRemoval.committerLeafIndex === 0
        && terminalRemoval.epoch === exchange.creator.group.epoch.toString()
        && !removalEvents.some((event) => event.kind === 'error'),
    'valid creator Remove emits one authenticated terminal event');
    assert(exchange.joiner.state === 'removed'
        && exchange.joiner.group === null
        && exchange.joiner.identity === null
        && exchange.joiner.keyPackageBundle === null
        && exchange.joiner.pskSecret === null
        && exchange.joiner.expectedGroupId === null
        && exchange.joiner.expectedCreatorKeyHash === null,
    'removed MLSSession drops all group, identity, bootstrap, and KeyPackage state');
    assert(exchange.joiner._proposalStore.size === 0
        && exchange.joiner._pendingUpdateProposals.size === 0
        && exchange.joiner._pendingSelfUpdates.size === 0
        && exchange.joiner._pendingSelfUpdate === null
        && exchange.joiner._pendingWelcomeCommits.size === 0
        && exchange.joiner._deferredEnvelopes.length === 0
        && exchange.joiner._deferredRemovals.size === 0
        && exchange.joiner._leafBySenderId.size === 0
        && exchange.joiner._senderIdByLeaf.size === 0
        && exchange.joiner._identityBySignatureKey.size === 0,
    'removed MLSSession clears every pending, routing, and identity cache');
    assert(Object.keys(removedGroup.epochSecrets).length === 0
        && removedGroup._chainStates.size === 0
        && removedGroup._prevEpoch === null
        && removedGroup.leafKeyPair === null
        && removedGroup.identity === null
        && removedGroup.parentKeyPairs.size === 0
        && removedSecretRefs.every(
            (bytes) => bytes.every((byte) => byte === 0),
        )
        && removedSessionPsk.every((byte) => byte === 0),
    'terminal removal zeroes retained symmetric Group and session secrets');
    let removedSendRejected = false;
    try {
        await exchange.joiner.sendMessage('must not send after removal');
    } catch (err) {
        removedSendRejected = err.message.includes('removed');
    }
    assert(removedSendRejected,
        'terminal removed state rejects all later application sends');

    // Also cover a proposal that was valid when received but sat in the
    // queue while some other local Commit advanced the creator. Its outer
    // authentication already succeeded, so the queue must retain and check
    // that authenticated epoch at fold time rather than trusting the still-
    // valid inner LeafNode signature.
    const queuedExchange = await createExchange();
    await queuedExchange.joiner.onRelayEnvelope({
        ...queuedExchange.commit,
        sender_id: 'creator-queued',
    });
    await queuedExchange.joiner.onRelayEnvelope({
        ...queuedExchange.welcome,
        sender_id: 'creator-queued',
    });
    const queuedJoinerOutBefore = queuedExchange.joinerOut.length;
    await queuedExchange.joiner.proposeUpdate();
    const queuedProposal = queuedExchange.joinerOut
        .slice(queuedJoinerOutBefore)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    await queuedExchange.creator.onRelayEnvelope({
        ...queuedProposal,
        sender_id: 'joiner-1',
    });
    assert(queuedExchange.creator._pendingUpdateProposals.size === 1,
        'current-epoch Update is buffered before an intervening Commit');
    const queuedEpoch = queuedExchange.creator.group.epoch;
    await queuedExchange.creator.group.commitUpdate();
    assert(queuedExchange.creator.group.epoch === queuedEpoch + 1n,
        'intervening local Commit advances beyond buffered proposal epoch');
    const queuedCreatorOutBefore = queuedExchange.creatorOut.length;
    await queuedExchange.creator.commitUpdate();
    const staleQueueGuardCommit = queuedExchange.creatorOut
        .slice(queuedCreatorOutBefore)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    const staleQueueGuardPm = parseCommitEnvelope(staleQueueGuardCommit);
    assert(staleQueueGuardPm.content.parsed.proposals.length === 0,
        'previously validated but now stale Update is not folded');
    assert(queuedExchange.creator._pendingUpdateProposals.size === 1,
        'stale queued Update remains until replacement Commit is accepted');
    await echoPendingCommit(queuedExchange.creator, staleQueueGuardCommit);
    assert(queuedExchange.creator._pendingUpdateProposals.size === 0,
        'stale authenticated Update is removed from the queue');

    // Two joiners may publish KeyPackages before the first Add is accepted.
    // The creator serializes the Commits, while each awaiting joiner must
    // retain only the Commit/Welcome pair addressed to its own KeyPackageRef.
    const multiCreatorOut = [];
    const multiPsk = new Uint8Array(32).fill(0x68);
    const multiCreator = new MLSSession({
        role: 'creator',
        send: (envelope) => multiCreatorOut.push(envelope),
        onEvent: () => {},
        pskSecret: multiPsk,
        relaySenderId: 'multi-creator',
    });
    await multiCreator.start();
    const multiPins = multiCreator.bootstrapPins;
    const multiAOut = [];
    const multiBOut = [];
    const multiA = new MLSSession({
        role: 'joiner',
        send: (envelope) => multiAOut.push(envelope),
        onEvent: () => {},
        pskSecret: multiPsk,
        expectedGroupId: multiPins.groupId,
        expectedCreatorKeyHash: multiPins.creatorKeyHash,
        relaySenderId: 'multi-a',
    });
    const multiB = new MLSSession({
        role: 'joiner',
        send: (envelope) => multiBOut.push(envelope),
        onEvent: () => {},
        pskSecret: multiPsk,
        expectedGroupId: multiPins.groupId,
        expectedCreatorKeyHash: multiPins.creatorKeyHash,
        relaySenderId: 'multi-b',
    });
    await multiA.start();
    await multiB.start();
    const multiAKp = multiAOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_KEY_PACKAGE,
    );
    const multiBKp = multiBOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_KEY_PACKAGE,
    );
    await multiCreator.onRelayEnvelope({ ...multiAKp, sender_id: 'multi-a' });
    await multiCreator.onRelayEnvelope({ ...multiBKp, sender_id: 'multi-b' });
    const multiCommitA = multiCreatorOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE,
    );
    await multiA.onRelayEnvelope({ ...multiCommitA, sender_id: 'multi-creator' });
    await multiB.onRelayEnvelope({ ...multiCommitA, sender_id: 'multi-creator' });
    assert(multiA._pendingWelcomeCommits.size === 1
        && multiB._pendingWelcomeCommits.size === 0,
    'first simultaneous Add is buffered only by its intended joiner');

    await echoPendingCommit(multiCreator, multiCommitA, 'multi-creator');
    const multiWelcomeA = multiCreatorOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_WELCOME,
    );
    const multiCommits = multiCreatorOut.filter(
        (envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE,
    );
    const multiCommitB = multiCommits[1];
    assert(Boolean(multiWelcomeA) && Boolean(multiCommitB),
        'creator serializes second simultaneous Add after first acceptance');
    await multiA.onRelayEnvelope({ ...multiWelcomeA, sender_id: 'multi-creator' });
    await multiB.onRelayEnvelope({ ...multiWelcomeA, sender_id: 'multi-creator' });
    assert(multiA.state === 'joined' && multiB.state === 'awaiting-welcome',
        'first Welcome joins only its KeyPackage owner');

    await multiA.onRelayEnvelope({ ...multiCommitB, sender_id: 'multi-creator' });
    await multiB.onRelayEnvelope({ ...multiCommitB, sender_id: 'multi-creator' });
    assert(multiB._pendingWelcomeCommits.size === 1,
        'second joiner buffers its own correlated Add after ignoring first');

    // Transport metadata is only a routing hint. Even if it is rewritten to
    // target B and name B's buffered Commit, the actual Welcome must contain
    // B's standard MLS KeyPackageRef before any join secrets are processed.
    let crossTargetWelcomeError = '';
    try {
        await multiB.onRelayEnvelope({
            ...multiWelcomeA,
            key_package_ref: multiB._keyPackageRef,
            commit_ref: multiCommitB.commit_ref,
            sender_id: 'multi-creator',
        });
    } catch (err) {
        crossTargetWelcomeError = err.message;
    }
    assert(crossTargetWelcomeError.includes(
        'targeted Welcome does not contain our KeyPackageRef',
    ) && multiB.state === 'awaiting-welcome'
        && multiB._pendingWelcomeCommits.size === 1,
    'rewritten Welcome metadata cannot retarget another joiner or consume state');

    await echoPendingCommit(multiCreator, multiCommitB, 'multi-creator');
    const multiWelcomes = multiCreatorOut.filter(
        (envelope) => envelope.wire_format === WireFormat.MLS_WELCOME,
    );
    const multiWelcomeB = multiWelcomes[1];
    await multiB.onRelayEnvelope({ ...multiWelcomeB, sender_id: 'multi-creator' });
    assert(multiA.state === 'joined' && multiB.state === 'joined'
        && multiCreator.group.epoch === multiA.group.epoch
        && multiA.group.epoch === multiB.group.epoch,
    'both simultaneous joiners converge after independently correlated Welcomes');
    assert(equalBytes(
        multiCreator.group.epochSecrets.epochAuthenticator,
        multiA.group.epochSecrets.epochAuthenticator,
    ) && equalBytes(
        multiA.group.epochSecrets.epochAuthenticator,
        multiB.group.epochSecrets.epochAuthenticator,
    ), 'three-member simultaneous-join flow converges cryptographically');

    // ProposalRef resolution is local to every recipient, not just the
    // creator and proposal author. Exercise a passive third member so a
    // regression that reintroduces creator-only buffering fails closed.
    const multiAOutBeforeProposal = multiAOut.length;
    await multiA.proposeUpdate();
    const multiProposal = multiAOut
        .slice(multiAOutBeforeProposal)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    await multiCreator.onRelayEnvelope({
        ...multiProposal,
        sender_id: 'multi-a',
    });
    await multiB.onRelayEnvelope({
        ...multiProposal,
        sender_id: 'multi-a',
    });
    const multiReferenceKey = [...multiA._proposalStore.keys()][0];
    assert(multiA._proposalStore.has(multiReferenceKey)
        && multiCreator._proposalStore.has(multiReferenceKey)
        && multiB._proposalStore.has(multiReferenceKey),
    'proposal author, creator, and passive member store the same ProposalRef');

    const multiCreatorOutBeforeUpdate = multiCreatorOut.length;
    await multiCreator.commitUpdate();
    const multiReferenceCommit = multiCreatorOut
        .slice(multiCreatorOutBeforeUpdate)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    const racingProposalB = await multiA.group.proposeUpdate();
    const racingProposalC = await multiA.group.proposeUpdate();
    const racingEnvelopeB = proposalEnvelope(racingProposalB);
    const racingEnvelopeC = proposalEnvelope(racingProposalC);
    await multiCreator.onRelayEnvelope({
        ...racingEnvelopeB,
        sender_id: 'multi-a',
    });
    await multiB.onRelayEnvelope({
        ...racingEnvelopeB,
        sender_id: 'multi-a',
    });
    let creatorRacingQuotaError = null;
    let passiveRacingQuotaError = null;
    try {
        await multiCreator.onRelayEnvelope({
            ...racingEnvelopeC,
            sender_id: 'multi-a',
        });
    } catch (err) {
        creatorRacingQuotaError = err;
    }
    try {
        await multiB.onRelayEnvelope({
            ...racingEnvelopeC,
            sender_id: 'multi-a',
        });
    } catch (err) {
        passiveRacingQuotaError = err;
    }
    const racingReferenceB =
        global.MLS.Group.proposalReferenceKey(racingProposalB.reference);
    const racingReferenceC =
        global.MLS.Group.proposalReferenceKey(racingProposalC.reference);
    assert(multiCreator._proposalStore.has(multiReferenceKey)
        && multiB._proposalStore.has(multiReferenceKey)
        && multiCreator._proposalStore.has(racingReferenceB)
        && multiB._proposalStore.has(racingReferenceB)
        && !multiCreator._proposalStore.has(racingReferenceC)
        && !multiB._proposalStore.has(racingReferenceC)
        && creatorRacingQuotaError?.mlsControlRejected === true
        && passiveRacingQuotaError?.mlsControlRejected === true,
    'Proposal race preserves every reference that a staged Commit may use');
    await echoPendingCommit(multiCreator, multiReferenceCommit, 'multi-creator');
    await multiA.onRelayEnvelope({
        ...multiReferenceCommit,
        sender_id: 'multi-creator',
    });
    await multiB.onRelayEnvelope({
        ...multiReferenceCommit,
        sender_id: 'multi-creator',
    });
    assert(multiCreator.group.epoch === multiA.group.epoch
        && multiA.group.epoch === multiB.group.epoch
        && equalBytes(
            multiCreator.group.epochSecrets.epochAuthenticator,
            multiB.group.epochSecrets.epochAuthenticator,
        ),
    'passive member resolves referenced Update and converges');
    assert(multiA._proposalStore.size === 0
        && multiCreator._proposalStore.size === 0
        && multiB._proposalStore.size === 0,
    'all members consume the ProposalRef store after accepted Commit');

    // The mutex must not deadlock an in-memory transport that resolves the
    // Commit send only after synchronously feeding its exact acceptance echo
    // back to the same session.
    let synchronousEchoSent = false;
    const synchronousEcho = await createExchange({
        acceptCommit: false,
        creatorSend: (envelope, creator) => {
            if (!synchronousEchoSent
                && envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE) {
                synchronousEchoSent = true;
                // The echo must carry the creator's own relay sender_id:
                // only an own exact echo may bypass the operation queue.
                // Any other sender_id queues behind the send that is
                // waiting for it, and the test used to deadlock here,
                // which let Node exit 0 with the rest of the suite unrun.
                return creator.onRelayEnvelope({
                    ...envelope,
                    sender_id: 'creator-self',
                });
            }
            return true;
        },
    });
    assert(synchronousEchoSent
        && synchronousEcho.creator._pendingCommit === null
        && synchronousEcho.creator.group.epoch
            === synchronousEcho.beforeAdd.epoch + 1n
        && Boolean(synchronousEcho.welcome),
    'exact synchronous Commit echo bypasses the queue only for atomic acceptance');

    // Every public MLSSession entry point shares one operation mutex. An
    // application encryption crosses signature, SecretTree, and AEAD awaits;
    // a periodic Commit requested in the middle must not fork a candidate
    // from that half-advanced send ratchet.
    const sendRace = await createExchange();
    await completeExchangeJoin(sendRace, 'creator-send-race');
    const sendRaceGroup = sendRace.creator.group;
    const originalEncrypt = sendRaceGroup.encryptApplicationMessage.bind(
        sendRaceGroup,
    );
    const encryptEntered = deferred();
    const releaseEncrypt = deferred();
    sendRaceGroup.encryptApplicationMessage = async (payload) => {
        encryptEntered.resolve();
        await releaseEncrypt.promise;
        // Do not copy this test hook into the PendingCommit candidate.
        delete sendRaceGroup.encryptApplicationMessage;
        return originalEncrypt(payload);
    };
    const sendRaceOutBefore = sendRace.creatorOut.length;
    const inFlightSend = sendRace.creator.sendMessage('serialize send first');
    await encryptEntered.promise;
    const commitAfterSend = sendRace.creator.commitUpdate();
    await Promise.resolve();
    await Promise.resolve();
    assert(sendRace.creator._pendingCommit === null
        && !sendRace.creatorOut.slice(sendRaceOutBefore).some(
            (envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE,
        ),
    'Commit waits while an application ratchet operation is in flight');
    releaseEncrypt.resolve();
    await inFlightSend;
    await commitAfterSend;
    const serializedSendOutput = sendRace.creatorOut.slice(sendRaceOutBefore);
    const serializedApplication = serializedSendOutput.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_PRIVATE_MESSAGE,
    );
    const serializedCommit = serializedSendOutput.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE,
    );
    assert(Boolean(serializedApplication) && Boolean(serializedCommit)
        && serializedSendOutput.indexOf(serializedApplication)
            < serializedSendOutput.indexOf(serializedCommit),
    'application transport handoff completes before queued Commit construction');
    await sendRace.joiner.onRelayEnvelope({
        ...serializedApplication,
        sender_id: 'creator-send-race',
    });
    await echoPendingCommit(sendRace.creator, serializedCommit);
    await sendRace.joiner.onRelayEnvelope({
        ...serializedCommit,
        sender_id: 'creator-send-race',
    });
    assert(sendRace.creator.group.epoch === sendRace.joiner.group.epoch
        && equalBytes(
            sendRace.creator.group.epochSecrets.epochAuthenticator,
            sendRace.joiner.group.epochSecrets.epochAuthenticator,
        ),
    'send/Commit interleaving converges on one authenticated epoch');

    // Concurrent UI sends must serialize the stateful SecretTree chain too,
    // not merely allocate distinct generation numbers. Every ciphertext must
    // remain decryptable in FIFO order after the preceding Commit.
    const burstOutBefore = sendRace.creatorOut.length;
    const burstEventsBefore = sendRace.joinerEvents.length;
    const burstCount = 12;
    await Promise.all(Array.from({ length: burstCount }, (_, index) =>
        sendRace.creator.sendMessage(`serialized burst ${index}`)));
    const burst = sendRace.creatorOut.slice(burstOutBefore).filter(
        (envelope) => envelope.wire_format === WireFormat.MLS_PRIVATE_MESSAGE,
    );
    for (const envelope of burst) {
        await sendRace.joiner.onRelayEnvelope({
            ...envelope,
            sender_id: 'creator-send-race',
        });
    }
    const burstMessages = sendRace.joinerEvents.slice(burstEventsBefore).filter(
        (event) => event.kind === 'message'
            && event.text.startsWith('serialized burst '),
    );
    assert(burst.length === burstCount && burstMessages.length === burstCount
        && burstMessages.every(
            (event, index) => event.text === `serialized burst ${index}`,
        ),
    'concurrent session sends consume the SecretTree chain exactly once each');

    // Receive-side authentication is part of the same critical section. If
    // a Commit snapshot overtook a decrypt, its previous-epoch grace state
    // would forget that the ciphertext had already been consumed and could
    // accept a replay after the Commit lands.
    const receiveRace = await createExchange();
    await completeExchangeJoin(receiveRace, 'creator-receive-race');
    const joinerOutBeforeRaceMessage = receiveRace.joinerOut.length;
    await receiveRace.joiner.sendMessage('consume before snapshot');
    const receiveRaceMessage = receiveRace.joinerOut
        .slice(joinerOutBeforeRaceMessage)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PRIVATE_MESSAGE);
    const receiveRaceGroup = receiveRace.creator.group;
    const originalDecrypt = receiveRaceGroup.decryptApplicationMessage.bind(
        receiveRaceGroup,
    );
    const decryptEntered = deferred();
    const releaseDecrypt = deferred();
    receiveRaceGroup.decryptApplicationMessage = async (wrapped) => {
        decryptEntered.resolve();
        await releaseDecrypt.promise;
        // Do not copy this test hook into the PendingCommit candidate.
        delete receiveRaceGroup.decryptApplicationMessage;
        return originalDecrypt(wrapped);
    };
    const receiveEventsBefore = receiveRace.creatorEvents.length;
    const inFlightReceive = receiveRace.creator.onRelayEnvelope({
        ...receiveRaceMessage,
        sender_id: 'joiner-1',
    });
    await decryptEntered.promise;
    const receiveRaceOutBefore = receiveRace.creatorOut.length;
    const commitAfterReceive = receiveRace.creator.commitUpdate();
    await Promise.resolve();
    await Promise.resolve();
    assert(receiveRace.creator._pendingCommit === null,
        'Commit waits for in-flight receive authentication and ratchet commit');
    releaseDecrypt.resolve();
    await inFlightReceive;
    await commitAfterReceive;
    const receiveRaceCommit = receiveRace.creatorOut
        .slice(receiveRaceOutBefore)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    assert(receiveRace.creatorEvents.slice(receiveEventsBefore).filter(
        (event) => event.kind === 'message'
            && event.text === 'consume before snapshot',
    ).length === 1,
    'in-flight message authenticates exactly once before Commit snapshot');
    await echoPendingCommit(receiveRace.creator, receiveRaceCommit);
    await receiveRace.creator.onRelayEnvelope({
        ...receiveRaceMessage,
        sender_id: 'joiner-1',
    });
    const receiveRaceEvents = receiveRace.creatorEvents.slice(receiveEventsBefore);
    assert(receiveRaceEvents.filter(
        (event) => event.kind === 'message'
            && event.text === 'consume before snapshot',
    ).length === 1 && receiveRaceEvents.some(
        (event) => event.kind === 'error'
            && (event.reason.includes('replayed')
                || event.reason.includes('expired application message')),
    ),
    'accepted candidate preserves receive consumption and rejects old-epoch replay');

    // A member Update can finish constructing authenticated old-epoch bytes
    // while a creator Commit arrives. The inbound Commit must wait until the
    // proposal and its private key are installed atomically, then consume
    // them as stale when it advances the epoch.
    const proposalRace = await createExchange();
    await completeExchangeJoin(proposalRace, 'creator-proposal-race');
    const proposalRaceEpoch = proposalRace.joiner.group.epoch;
    const proposalRaceCreatorOutBefore = proposalRace.creatorOut.length;
    await proposalRace.creator.commitUpdate();
    const proposalRaceCommit = proposalRace.creatorOut
        .slice(proposalRaceCreatorOutBefore)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    const proposalRaceGroup = proposalRace.joiner.group;
    const originalPropose = proposalRaceGroup.proposeUpdate.bind(
        proposalRaceGroup,
    );
    const proposalBuilt = deferred();
    const releaseProposal = deferred();
    proposalRaceGroup.proposeUpdate = async () => {
        const proposed = await originalPropose();
        proposalBuilt.resolve();
        await releaseProposal.promise;
        delete proposalRaceGroup.proposeUpdate;
        return proposed;
    };
    const proposalRaceOutBefore = proposalRace.joinerOut.length;
    const inFlightProposal = proposalRace.joiner.proposeUpdate();
    await proposalBuilt.promise;
    const incomingDuringProposal = proposalRace.joiner.onRelayEnvelope({
        ...proposalRaceCommit,
        sender_id: 'creator-proposal-race',
    });
    await Promise.resolve();
    await Promise.resolve();
    assert(proposalRace.joiner.group.epoch === proposalRaceEpoch
        && proposalRace.joiner._proposalStore.size === 0,
    'incoming Commit cannot overtake an in-flight local Update proposal');
    releaseProposal.resolve();
    await inFlightProposal;
    await incomingDuringProposal;
    const serializedProposal = proposalRace.joinerOut
        .slice(proposalRaceOutBefore)
        .find((envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE);
    assert(Boolean(serializedProposal)
        && proposalRace.joiner.group.epoch === proposalRaceEpoch + 1n
        && proposalRace.joiner._proposalStore.size === 0
        && proposalRace.joiner._pendingSelfUpdates.size === 0
        && proposalRace.joiner._pendingSelfUpdate === null,
    'proposal completes first and subsequent Commit atomically clears stale state');
    assert(!proposalRace.joinerEvents.some(
        (event) => event.kind === 'error'
            && event.reason.includes('proposeUpdate failed'),
    ), 'serialized proposal/Commit race produces no mixed-epoch proposal error');
    await echoPendingCommit(proposalRace.creator, proposalRaceCommit);

    // Transport rejection rolls back proposal-store bookkeeping, and the
    // promise mutex remains usable by the next attempt.
    const rollbackProposal = await createExchange();
    await completeExchangeJoin(rollbackProposal, 'creator-proposal-rollback');
    const normalProposalSend = rollbackProposal.joiner.send;
    rollbackProposal.joiner.send = (envelope) => {
        if (envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE) return false;
        return normalProposalSend(envelope);
    };
    const rollbackEventsBefore = rollbackProposal.joinerEvents.length;
    await rollbackProposal.joiner.proposeUpdate();
    assert(rollbackProposal.joiner._proposalStore.size === 0
        && rollbackProposal.joiner._pendingSelfUpdates.size === 0
        && rollbackProposal.joiner._pendingSelfUpdate === null,
    'transport-rejected Update proposal rolls back all pending local state');
    assert(rollbackProposal.joinerEvents.slice(rollbackEventsBefore).some(
        (event) => event.kind === 'error'
            && event.reason.includes('transport rejected envelope'),
    ), 'transport-rejected Update proposal reports a fail-closed error');
    rollbackProposal.joiner.send = normalProposalSend;
    const retryProposalOutBefore = rollbackProposal.joinerOut.length;
    await rollbackProposal.joiner.proposeUpdate();
    assert(rollbackProposal.joinerOut.slice(retryProposalOutBefore).some(
        (envelope) => envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE,
    ) && rollbackProposal.joiner._proposalStore.size === 1
        && rollbackProposal.joiner._pendingSelfUpdates.size === 1,
    'operation mutex recovers after rejection and accepts the next proposal');

    const storeBeforeTransportFailure =
        [...rollbackProposal.joiner._proposalStore.entries()];
    const refsBeforeTransportFailure = [
        ...rollbackProposal.joiner._proposalRefsBySender.entries(),
    ].map(([leafIndex, references]) => [leafIndex, [...references]]);
    const keysBeforeTransportFailure =
        [...rollbackProposal.joiner._pendingSelfUpdates.entries()];
    const latestBeforeTransportFailure =
        rollbackProposal.joiner._pendingSelfUpdate;
    rollbackProposal.joiner.send = (envelope) => {
        if (envelope.wire_format === WireFormat.MLS_PUBLIC_MESSAGE) {
            return false;
        }
        return normalProposalSend(envelope);
    };
    await rollbackProposal.joiner.proposeUpdate();
    assert(
        storeBeforeTransportFailure.every(([key, value]) =>
            rollbackProposal.joiner._proposalStore.get(key) === value)
        && rollbackProposal.joiner._proposalStore.size
            === storeBeforeTransportFailure.length
        && JSON.stringify([
            ...rollbackProposal.joiner._proposalRefsBySender.entries(),
        ]) === JSON.stringify(refsBeforeTransportFailure)
        && keysBeforeTransportFailure.every(([key, value]) =>
            rollbackProposal.joiner._pendingSelfUpdates.get(key) === value)
        && rollbackProposal.joiner._pendingSelfUpdates.size
            === keysBeforeTransportFailure.length
        && rollbackProposal.joiner._pendingSelfUpdate
            === latestBeforeTransportFailure,
    'transport failure after bounded insertion restores the exact prior ProposalRef state');

    const noCommitExchange = await createExchange();
    let noCommitError = null;
    try {
        await noCommitExchange.joiner.onRelayEnvelope({
            ...noCommitExchange.welcome,
            sender_id: 'creator-2',
        });
    } catch (err) {
        noCommitError = err;
    }
    assert(
        noCommitError?.mlsControlRejected === true
            && noCommitError.message.includes(
                'without its matching buffered Commit',
            ),
        'Welcome without buffered Commit is consumably rejected fail-closed',
        noCommitError?.message,
    );
    assert(noCommitExchange.joiner.state === 'awaiting-welcome',
        'failed Welcome does not advance joiner state');

    // Creator-centric policy must also hold before Group.join is entered.
    // First establish a real leaf-1 member, then let that member construct an
    // otherwise valid Add + Welcome for a fresh session.  The buffered Commit
    // is authentic and GroupInfo.signer matches it, but neither is leaf 0.
    const unauthorizedExchange = await createExchange();
    await unauthorizedExchange.joiner.onRelayEnvelope({
        ...unauthorizedExchange.commit,
        sender_id: 'creator-3',
    });
    await unauthorizedExchange.joiner.onRelayEnvelope({
        ...unauthorizedExchange.welcome,
        sender_id: 'creator-3',
    });
    const targetOut = [];
    const targetEvents = [];
    const target = new MLSSession({
        role: 'joiner',
        send: (envelope) => targetOut.push(envelope),
        onEvent: (event) => targetEvents.push(event),
        pskSecret: DEFAULT_PSK,
        expectedGroupId: unauthorizedExchange.creator.bootstrapPins.groupId,
        expectedCreatorKeyHash:
            unauthorizedExchange.creator.bootstrapPins.creatorKeyHash,
        relaySenderId: 'target-1',
    });
    await target.start();
    const unauthorized = await unauthorizedExchange.joiner.group.commitAddMember({
        keyPackageBytes: target.keyPackageBundle.keyPackageBytes,
    });
    const unauthorizedCommitBody = global.MLS.MLSMessage.parseMLSMessage(
        unauthorized.commitMessage,
    ).body;
    let nonCreatorError = '';
    try {
        await target.onRelayEnvelope({
            type: 'mls',
            payload: global.MLS.Codec.bytesToBase64Url(unauthorizedCommitBody),
            wire_format: WireFormat.MLS_PUBLIC_MESSAGE,
            key_package_ref: target._keyPackageRef,
            commit_ref: global.MLS.Codec.bytesToBase64Url(
                await global.MLS.Labeled.sha256(unauthorizedCommitBody),
            ),
            sender_id: 'non-creator-1',
        });
    } catch (err) {
        nonCreatorError = err.message;
    }
    assert(
        nonCreatorError.includes('was not sent by creator leaf 0'),
        'MLSSession rejects correlated Add Commit from non-creator leaf',
        nonCreatorError,
    );
    assert(target.state === 'awaiting-welcome' && target.group === null,
        'non-creator Add leaves target unjoined');
    assert(target._pendingWelcomeCommits.size === 0,
        'rejected non-creator Add is never buffered');

    // A PSK alone is insufficient to identify the intended MLS group. A
    // joiner with an old/bare link must fail before publishing a KeyPackage.
    const unpinnedOut = [];
    const unpinned = new MLSSession({
        role: 'joiner',
        send: (envelope) => unpinnedOut.push(envelope),
        onEvent: () => {},
        pskSecret: DEFAULT_PSK,
        relaySenderId: 'unpinned',
    });
    let missingPinsError = '';
    try {
        await unpinned.start();
    } catch (err) {
        missingPinsError = err.message;
    }
    assert(missingPinsError.includes('missing authenticated group_id / creator-key pins'),
        'joiner without bootstrap pins fails closed before handshake', missingPinsError);
    assert(unpinned.state === 'idle' && unpinnedOut.length === 0,
        'unpinned joiner does not publish a KeyPackage');

    // Model a party that knows the same PSK but starts a fresh MLS group with
    // itself as leaf 0. The Commit and Welcome are internally valid and pass
    // the creator-only index rule, but the trusted creator's group_id pin must
    // keep the victim out of the alternative group.
    const alternativePsk = new Uint8Array(32).fill(0x7a);
    const trustedCreator = new MLSSession({
        role: 'creator', send: () => {}, onEvent: () => {},
        pskSecret: alternativePsk,
        relaySenderId: 'trusted-creator',
    });
    await trustedCreator.start();
    const attackerOut = [];
    const alternateEvents = [];
    const alternateCreator = new MLSSession({
        role: 'creator',
        send: (envelope) => attackerOut.push(envelope),
        onEvent: (event) => alternateEvents.push(event),
        pskSecret: alternativePsk,
        relaySenderId: 'alternate-creator',
    });
    await alternateCreator.start();
    const victimOut = [];
    const victim = new MLSSession({
        role: 'joiner',
        send: (envelope) => victimOut.push(envelope),
        onEvent: () => {},
        pskSecret: alternativePsk,
        expectedGroupId: trustedCreator.bootstrapPins.groupId,
        expectedCreatorKeyHash: trustedCreator.bootstrapPins.creatorKeyHash,
        relaySenderId: 'victim-route',
    });
    await victim.start();
    const victimKeyPackage = victimOut.find(
        (envelope) => envelope.wire_format === WireFormat.MLS_KEY_PACKAGE,
    );
    let alternateProofError = null;
    try {
        await alternateCreator.onRelayEnvelope({
            ...victimKeyPackage,
            sender_id: 'victim-route',
        });
    } catch (err) {
        alternateProofError = err;
    }
    assert(alternateCreator._pendingCommit === null
        && attackerOut.length === 0
        && alternateProofError?.mlsControlRejected === true
        && alternateEvents.some((event) =>
            event.reason?.includes('bootstrap proof is invalid')),
    'KeyPackage proof is bound to the intended group and creator pins');

    // Construct the alternative-group Add below the MLSSession admission
    // layer so the pre-Welcome group_id pin remains independently covered.
    const alternate = await alternateCreator.group.commitAddMember({
        keyPackageBytes: victim.keyPackageBundle.keyPackageBytes,
    });
    const alternateCommitBody = global.MLS.MLSMessage.parseMLSMessage(
        alternate.commitMessage,
    ).body;
    const alternateCommit = {
        type: 'mls',
        payload: global.MLS.Codec.bytesToBase64Url(alternateCommitBody),
        wire_format: WireFormat.MLS_PUBLIC_MESSAGE,
        key_package_ref: victim._keyPackageRef,
        commit_ref: global.MLS.Codec.bytesToBase64Url(
            await global.MLS.Labeled.sha256(alternateCommitBody),
        ),
    };
    let alternateGroupError = '';
    try {
        await victim.onRelayEnvelope({
            ...alternateCommit,
            sender_id: 'alternate-creator',
        });
    } catch (err) {
        alternateGroupError = err.message;
    }
    assert(alternateGroupError.includes('unexpected group_id'),
        'same-PSK alternative Add is rejected by group_id pin', alternateGroupError);
    assert(victim.state === 'awaiting-welcome' && victim.group === null,
        'alternative-group Add leaves victim unjoined');

    await preWelcomeProposalGap();
    await collidingUpdateProposal();
    await oversizedKeyPackages();
    await deterministicRejectionsByType();

    console.log('');
    console.log(`mls-session-join: ${passed} passed, ${failed} failed`);
    process.exit(failed === 0 ? 0 : 1);
}

// ---------------------------------------------------------------------------
// A small in-memory relay for multi-member scenarios: deliver() stamps the
// relay sender_id and drops own echoes unless the session asks for them.
// ---------------------------------------------------------------------------
function relayPeer(role, id, pins) {
    const out = [];
    const events = [];
    const session = new MLSSession({
        role,
        send: (envelope) => { out.push(envelope); return true; },
        cancelPendingControl: () => true,
        onEvent: (event) => events.push(event),
        pskSecret: DEFAULT_PSK,
        expectedGroupId: pins ? pins.groupId : undefined,
        expectedCreatorKeyHash: pins ? pins.creatorKeyHash : undefined,
        relaySenderId: id,
    });
    return { session, out, events, id };
}

async function deliver(to, envelope, fromId) {
    const message = { ...envelope, sender_id: fromId };
    if (fromId === to.id && !to.session.shouldHandleOwnEnvelope(message)) {
        return 'own-echo-dropped';
    }
    try {
        await to.session.onRelayEnvelope(message);
        return 'ok';
    } catch (err) {
        return err;
    }
}

function takeOut(peer, predicate) {
    const index = peer.out.findIndex(predicate);
    return index < 0 ? null : peer.out.splice(index, 1)[0];
}

const isKeyPackageEnvelope = (e) => e.wire_format === WireFormat.MLS_KEY_PACKAGE;
const isWelcomeEnvelope = (e) => e.wire_format === WireFormat.MLS_WELCOME;
const isCommitEnvelope = (e) => e.wire_format === WireFormat.MLS_PUBLIC_MESSAGE
    && typeof e.commit_ref === 'string';
const isProposalEnvelope = (e) => e.wire_format === WireFormat.MLS_PUBLIC_MESSAGE
    && !e.commit_ref;

/** Honest join of `joiner` by `creator`, with `others` already members. */
async function relayJoin(creator, joiner, others) {
    await joiner.session.start();
    await deliver(creator, takeOut(joiner, isKeyPackageEnvelope), joiner.id);
    const commit = takeOut(creator, isCommitEnvelope);
    for (const other of others) await deliver(other, commit, creator.id);
    await deliver(joiner, commit, creator.id);
    await deliver(creator, commit, creator.id);
    const welcome = takeOut(creator, isWelcomeEnvelope);
    await deliver(joiner, welcome, creator.id);
    await deliver(creator, welcome, creator.id);
}

/**
 * M-03: a member's Update Proposal sequenced between the Add Commit that
 * admits a joiner and that joiner's Welcome belongs to the new epoch. The
 * creator may fold it by ProposalRef, so the joiner keeps it (bounded) while
 * it waits and verifies it after joining; otherwise the folding Commit
 * leaves the joiner unable to resolve the reference, a terminal desync.
 */
async function preWelcomeProposalGap() {
    console.log('# MLS session - Proposal between an Add Commit and its Welcome (M-03)');
    const creator = relayPeer('creator', 'gap-creator');
    await creator.session.start();
    const pins = creator.session.bootstrapPins;
    const alice = relayPeer('joiner', 'gap-alice', pins);
    await relayJoin(creator, alice, []);

    const bob = relayPeer('joiner', 'gap-bob', pins);
    await bob.session.start();
    await deliver(creator, takeOut(bob, isKeyPackageEnvelope), bob.id);
    const addBob = takeOut(creator, isCommitEnvelope);
    await deliver(alice, addBob, creator.id);
    await deliver(bob, addBob, creator.id);
    await deliver(creator, addBob, creator.id);
    const welcomeBob = takeOut(creator, isWelcomeEnvelope);

    // Relay order: Add(Bob), Alice's Update for the new epoch, Welcome(Bob).
    await alice.session.proposeUpdate();
    const update = takeOut(alice, isProposalEnvelope);
    await deliver(creator, update, alice.id);
    const bufferedResult = await deliver(bob, update, alice.id);
    assert(bufferedResult === 'ok' && bob.session.state === 'awaiting-welcome'
        && bob.session._preWelcomeProposals.length === 1,
    'joiner awaiting its Welcome keeps the new-epoch Proposal');

    // An unrelated Proposal (wrong epoch) and a third one from the same
    // relay sender are not kept.
    const wrongEpoch = mutateProposalEnvelope(update, (pm) => {
        pm.content.epoch += 5n;
    });
    await deliver(bob, wrongEpoch, 'gap-other');
    await deliver(bob, update, alice.id);
    await deliver(bob, update, alice.id);
    assert(bob.session._preWelcomeProposals.length === 2,
        'pre-Welcome Proposals are bounded per sender and by epoch');

    await deliver(bob, welcomeBob, creator.id);
    await deliver(creator, welcomeBob, creator.id);
    assert(bob.session.state === 'joined'
        && bob.session._proposalStore.size === 1
        && bob.session._preWelcomeProposals.length === 0,
    'after joining, the kept Proposal is authenticated into the store once');

    await creator.session.commitUpdate();
    const fold = takeOut(creator, isCommitEnvelope);
    await deliver(creator, fold, creator.id);
    await deliver(alice, fold, creator.id);
    const bobResult = await deliver(bob, fold, creator.id);
    assert(bobResult === 'ok' && bob.session.state === 'joined'
        && bob.session.group.epoch === creator.session.group.epoch
        && equalBytes(
            bob.session.group.epochSecrets.epochAuthenticator,
            creator.session.group.epochSecrets.epochAuthenticator,
        ),
    'the new member applies the Commit that folds that Proposal by reference',
    bobResult instanceof Error ? bobResult.message : '');
    assert(alice.events.some((event) => event.kind === 'commit-applied'
        && event.selfUpdated === true),
    'the proposer installs its own Update from that Commit');
}

/** A validly signed Update for `group`'s own leaf with a chosen key. */
async function craftUpdateWithKey(group, encryptionKey) {
    const M = global.MLS;
    const leaf = M.Group.buildSelfLeaf({
        encryptionKeyBytes: encryptionKey,
        signatureKeyBytes: group.identity.signaturePublicKeyBytes,
        credentialIdentity: group.identity.signaturePublicKeyBytes,
        leafNodeSource: M.Nodes.LeafNodeSource.UPDATE,
    });
    leaf.signature = await M.Group.signLeafNodeInCommit(
        group.identity.signaturePrivateKey, leaf, group.groupId, group.myLeafIndex,
    );
    const content = {
        groupId: group.groupId,
        epoch: group.epoch,
        sender: { senderType: M.Framing.SenderType.MEMBER, leafIndex: group.myLeafIndex },
        authenticatedData: new Uint8Array(0),
        contentType: M.Framing.ContentType.PROPOSAL,
        payload: M.Proposal.proposalBytes({
            proposalType: M.Proposal.ProposalType.UPDATE, leafNode: leaf,
        }),
    };
    const wireFormat = WireFormat.MLS_PUBLIC_MESSAGE;
    const auth = {
        signature: await M.PublicMessage.signFramedContent(
            group.identity.signaturePrivateKey, wireFormat, content,
            group._buildGroupContextStruct(),
        ),
    };
    const membershipTag = await M.PublicMessage.computeMembershipTag(
        group.epochSecrets.membershipKey, wireFormat, content, auth,
        group._buildGroupContextStruct(),
    );
    return {
        type: 'mls',
        wire_format: wireFormat,
        payload: M.Codec.bytesToBase64Url(
            M.PublicMessage.publicMessageBytes({ content, auth, membershipTag }),
        ),
    };
}

/**
 * M-04: a member copying another member's fresh Update encryption_key into
 * its own validly signed Update made every periodic Commit fail the final
 * tree key-uniqueness gate, freezing PCS rotation for the whole epoch. The
 * copy is now refused by every member, and a Commit whose fold fails for
 * any reason falls back to the creator's path-only re-key.
 */
async function collidingUpdateProposal() {
    console.log('# MLS session - colliding Update proposals cannot freeze PCS (M-04)');
    const creator = relayPeer('creator', 'pcs-creator');
    await creator.session.start();
    const pins = creator.session.bootstrapPins;
    const alice = relayPeer('joiner', 'pcs-alice', pins);
    await relayJoin(creator, alice, []);
    const mallory = relayPeer('joiner', 'pcs-mallory', pins);
    await relayJoin(creator, mallory, [alice]);

    await alice.session.proposeUpdate();
    const aliceUpdate = takeOut(alice, isProposalEnvelope);
    await deliver(creator, aliceUpdate, alice.id);
    await deliver(mallory, aliceUpdate, alice.id);
    const verifiedAlice = await creator.session.group.verifyUpdateProposal(
        wrapPublicEnvelope(aliceUpdate),
    );
    const copied = await craftUpdateWithKey(
        mallory.session.group, verifiedAlice.proposal.leafNode.encryptionKey,
    );
    const creatorResult = await deliver(creator, copied, mallory.id);
    const aliceResult = await deliver(alice, copied, mallory.id);
    assert(creatorResult?.mlsControlRejected === true
        && aliceResult?.mlsControlRejected === true
        && creator.session._pendingUpdateProposals.size === 1
        && creator.session._proposalStore.size === 1
        && alice.session._proposalStore.size === 1,
    'an Update reusing a stored Update encryption_key is refused by every member',
    creatorResult instanceof Error ? creatorResult.message : String(creatorResult));

    const epochBefore = creator.session.group.epoch;
    await creator.session.commitUpdate();
    const fold = takeOut(creator, isCommitEnvelope);
    assert(Boolean(fold) && creator.session._pendingCommit?.foldedUpdates === 1,
        "the periodic Commit still folds the honest member's Update");
    await deliver(creator, fold, creator.id);
    await deliver(alice, fold, creator.id);
    await deliver(mallory, fold, creator.id);
    assert(creator.session.group.epoch === epochBefore + 1n
        && alice.session.group.epoch === creator.session.group.epoch
        && mallory.session.group.epoch === creator.session.group.epoch,
    'PCS rotation advances the epoch for every member');

    // Any other fold failure: queue two Updates that cannot be combined by
    // bypassing the store, as a future bug might. The Commit must still be
    // staged, path-only.
    await alice.session.proposeUpdate();
    const second = takeOut(alice, isProposalEnvelope);
    await deliver(creator, second, alice.id);
    await deliver(mallory, second, alice.id);
    const verifiedSecond = await creator.session.group.verifyUpdateProposal(
        wrapPublicEnvelope(second),
    );
    const clash = await creator.session.group.verifyUpdateProposal(
        wrapPublicEnvelope(await craftUpdateWithKey(
            mallory.session.group, verifiedSecond.proposal.leafNode.encryptionKey,
        )),
    );
    creator.session._pendingUpdateProposals.set(clash.senderLeafIndex, clash);
    const epochBeforeFallback = creator.session.group.epoch;
    await creator.session.commitUpdate();
    const pathOnly = takeOut(creator, isCommitEnvelope);
    assert(Boolean(pathOnly) && creator.session._pendingCommit?.foldedUpdates === 0
        && creator.events.some((event) => event.kind === 'error'
            && event.reason.includes('committing path-only')),
    'a fold failure falls back to a path-only Commit');
    await deliver(creator, pathOnly, creator.id);
    const aliceFallback = await deliver(alice, pathOnly, creator.id);
    const malloryFallback = await deliver(mallory, pathOnly, creator.id);
    assert(aliceFallback === 'ok' && malloryFallback === 'ok'
        && creator.session.group.epoch === epochBeforeFallback + 1n
        && alice.session.group.epoch === creator.session.group.epoch,
    'members apply the path-only fallback Commit');
}

/** A fully signed KeyPackage whose LeafNode carries `padBytes` of extension. */
async function paddedKeyPackage(padBytes) {
    const M = global.MLS;
    const sig = await M.Signature.generateKeyPair();
    const init = await M.HPKE.generateKeyPair();
    const enc = await M.HPKE.generateKeyPair();
    const leaf = M.Group.buildSelfLeaf({
        encryptionKeyBytes: enc.publicKeyBytes,
        signatureKeyBytes: sig.publicKeyBytes,
        credentialIdentity: sig.publicKeyBytes,
        leafNodeSource: M.Nodes.LeafNodeSource.KEY_PACKAGE,
    });
    leaf.capabilities.extensions = [0xff00];
    leaf.extensions = [{ extensionType: 0xff00, extensionData: new Uint8Array(padBytes) }];
    leaf.signature = await M.Group.signLeafNodeForKeyPackage(sig.privateKey, leaf);
    const kp = {
        version: 1, cipherSuite: 7, initKey: init.publicKeyBytes,
        leafNode: leaf, extensions: [], signature: new Uint8Array(0),
    };
    kp.signature = await M.Labeled.signWithLabel(
        sig.privateKey, 'KeyPackageTBS', M.KeyPackage.keyPackageTbsBytes(kp),
    );
    return M.KeyPackage.keyPackageBytes(kp);
}

/**
 * M-05: link holders could publish KeyPackages padded to the relay's
 * 16 KiB KeyPackage cap. After four such leaves every later Welcome
 * carried a ratchet_tree over the relay's 64 KiB limit and was silently
 * dropped, so nobody could join any more. LeafNodes and KeyPackages are now
 * bounded by the profile, and an Add whose Welcome or Commit would not fit
 * the relay limits is refused before it is staged.
 */
async function oversizedKeyPackages() {
    console.log('# MLS session - inflated KeyPackages cannot block later joins (M-05)');
    const creator = relayPeer('creator', 'size-creator');
    await creator.session.start();
    const pins = creator.session.bootstrapPins;
    const offer = async (keyPackageBytes, senderId) => deliver(creator, {
        type: 'mls',
        wire_format: WireFormat.MLS_KEY_PACKAGE,
        payload: global.MLS.Codec.bytesToBase64Url(keyPackageBytes),
        bootstrap_proof: await bootstrapProofForSender({
            pskSecret: DEFAULT_PSK,
            groupId: pins.groupId,
            creatorKeyHash: pins.creatorKeyHash,
            senderId,
            keyPackageBytes,
        }),
    }, senderId);

    const results = [];
    for (let i = 0; i < 5; i += 1) {
        results.push(await offer(await paddedKeyPackage(16 * 1024 - 470), `size-pad-${i}`));
    }
    assert(results.every((result) => result?.mlsControlRejected === true
        && result.message.includes('profile maximum'))
        && creator.session._pendingCommit === null
        && creator.session.group.epoch === 0n,
    'KeyPackages padded toward the relay cap are refused at admission',
    results[0] instanceof Error ? results[0].message : String(results[0]));
    const nearLimit = await offer(
        await paddedKeyPackage(global.MLS.Group.MAX_LEAF_NODE_BYTES), 'size-near',
    );
    assert(nearLimit?.mlsControlRejected === true,
        'a LeafNode just over the profile maximum is refused');

    const honest = relayPeer('joiner', 'size-honest', pins);
    await relayJoin(creator, honest, []);
    assert(honest.session.state === 'joined' && creator.session.group.epoch === 1n,
        'an honest joiner is still admitted afterwards');

    // Defense in depth: an Add whose Welcome would exceed the relay limits
    // is not staged even if a larger tree slipped past the leaf bounds.
    const late = relayPeer('joiner', 'size-late', pins);
    await late.session.start();
    const realFork = creator.session.group.forkForPendingCommit.bind(creator.session.group);
    creator.session.group.forkForPendingCommit = () => {
        const candidate = realFork();
        const realAdd = candidate.commitAddMember.bind(candidate);
        candidate.commitAddMember = async (args) => {
            const out = await realAdd(args);
            const huge = new Uint8Array(129 * 1024);
            huge.set(out.welcomeMessage.subarray(0, 4));
            return { ...out, welcomeMessage: huge };
        };
        return candidate;
    };
    const oversized = await deliver(creator, takeOut(late, isKeyPackageEnvelope), late.id);
    creator.session.group.forkForPendingCommit = realFork;
    assert(oversized?.mlsControlRejected === true
        && oversized.message.includes('relay size limits')
        && creator.session._pendingCommit === null
        && !creator.out.some(isCommitEnvelope),
    'an Add whose Welcome exceeds the relay limit is refused, not staged',
    oversized instanceof Error ? oversized.message : String(oversized));
}

/**
 * M-06: failures were classified by message prefix, and the list said
 * "ratchet_tree:" where the code throws "ratchet-tree:". A relay that
 * rewrote the Welcome's unauthenticated ratchet_tree so node 0 is a
 * ParentNode therefore got a retryable error: the ordered control was
 * never consumed and the joiner reconnected and replayed it forever.
 * Group control failures are now deterministic by type.
 */
async function deterministicRejectionsByType() {
    console.log('# MLS session - deterministic rejections are classified by type (M-06)');
    const M = global.MLS;
    const creator = relayPeer('creator', 'class-creator');
    await creator.session.start();
    const joiner = relayPeer('joiner', 'class-joiner', creator.session.bootstrapPins);
    await joiner.session.start();
    await deliver(creator, takeOut(joiner, isKeyPackageEnvelope), joiner.id);
    const commit = takeOut(creator, isCommitEnvelope);
    await deliver(joiner, commit, creator.id);
    await deliver(creator, commit, creator.id);
    const welcome = takeOut(creator, isWelcomeEnvelope);

    const tree = M.Nodes.parseRatchetTree(M.Codec.base64UrlToBytes(welcome.ratchet_tree));
    tree[0] = {
        nodeType: M.Nodes.NodeType.PARENT,
        parent: {
            encryptionKey: tree[1].parent.encryptionKey,
            parentHash: new Uint8Array(0),
            unmergedLeaves: [],
        },
    };
    const reshaped = {
        ...welcome,
        ratchet_tree: M.Codec.bytesToBase64Url(M.Nodes.ratchetTreeBytes(tree)),
    };
    const attempts = [];
    for (let i = 0; i < 3; i += 1) attempts.push(await deliver(joiner, reshaped, creator.id));
    assert(attempts.every((err) => err?.mlsControlRejected === true
        && err.mlsRetryControl !== true
        && err.message.includes('ratchet-tree:')),
    'a Welcome tree with a ParentNode at a leaf position is a consumed rejection',
    attempts[0] instanceof Error ? attempts[0].message : String(attempts[0]));
    const truncated = { ...welcome, ratchet_tree: M.Codec.bytesToBase64Url(new Uint8Array([0x05, 1])) };
    const truncatedResult = await deliver(joiner, truncated, creator.id);
    assert(truncatedResult?.mlsControlRejected === true,
        'a truncated Welcome tree is a consumed rejection as well');
    assert(joiner.session.state === 'awaiting-welcome'
        && await deliver(joiner, welcome, creator.id) === 'ok'
        && joiner.session.state === 'joined',
    'the authentic Welcome still joins after the rejected ones');

    // Errors raised below the Group entry points keep a deterministic
    // class whatever their type or text, a TypeError from malformed input
    // included.
    const group = creator.session.group;
    const typeErrors = [];
    for (const input of [undefined, new Uint8Array([0, 1, 0, 1, 7])]) {
        try { await group.verifyUpdateProposal(input); } catch (err) { typeErrors.push(err); }
    }
    assert(typeErrors.length === 2
        && typeErrors.every((err) => err.mlsValidationFailure === true
            && err.mlsRetryControl !== true),
    'malformed-input failures of any Error type are deterministic',
    typeErrors.map((err) => `${err.constructor.name}: ${err.message}`).join(' | '));
}

// A promise that never settles (for example a mutex deadlock) drains the
// event loop, and Node then exits 0 although main() never finished. Treat
// that as a failure instead of a silent pass.
process.on('beforeExit', () => {
    console.error(`fatal: main() stalled after ${passed} passed, ${failed} failed`);
    process.exit(3);
});

main().catch((err) => {
    console.error('fatal:', err);
    process.exit(2);
});
