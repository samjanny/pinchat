/**
 * Main app - Alpine.js CSP-compatible Global Store for chat room
 */

// Read room ID from URL (only parameter needed)
// Room configuration (type, ttl, max) will be provided by server via WebSocket
const urlParams = new URLSearchParams(window.location.search);
const MAX_CHAT_HISTORY_ENTRIES = 250;
const MAX_CHAT_HISTORY_BYTES = 8 * 1024 * 1024;
const MAX_CHAT_HISTORY_PIXELS = 16 * 1024 * 1024;
const MAX_IMAGE_DIMENSION = 8192;
const MAX_IMAGE_PIXELS = 8 * 1024 * 1024;
const MAX_PENDING_IMAGE_DECODES = 2;
const MAX_PENDING_IMAGE_DECODE_BYTES = 4 * 1024 * 1024;
// The range the relay itself accepts for MAX_IMAGE_SIZE. The value a relay
// announces is used inside this range and not beyond it: it is also the
// largest decrypted image this client will take from a peer.
const MIN_ROOM_IMAGE_BYTES = 1024;
const MAX_ROOM_IMAGE_BYTES = 2 * 1024 * 1024;
// Numbers each 1:1 handshake attempt, so that a late callback can tell
// whether the ECDH manager it belongs to is still the current one.
let ecdhHandshakeSerial = 0;

// Banners for the `error` frames the relay sends, keyed by the relay's exact
// text (src/handlers/websocket.rs). The relay's string is a lookup key and is
// never displayed: a hostile relay could otherwise put any instruction it
// liked in the page's error banner (audit C-F6). Unknown texts get the
// generic banner.
const RELAY_ERROR_BANNERS = new Map([
    ['Room is full or reconnect is unavailable',
        'The room is full, or this connection could not be resumed.'],
    ['Unable to establish reconnect state',
        'The server could not set up this connection. Refresh to try again.'],
    ['Secure group replay window is unavailable',
        'The server no longer has the group history this tab needs. Refresh to rejoin.'],
    ['Secure group control stream did not advance',
        'The server could not deliver the group updates in order. Refresh to rejoin.'],
    ['Unable to establish secure group lifecycle',
        'The server could not set up the group connection. Refresh to try again.'],
    ['Unable to establish group creator control boundary',
        'The server could not set up the group for its creator. Create a new room.'],
    ['The message was not sent because it exceeds the server size limit.',
        'The message was not sent because it exceeds the server size limit.'],
    ['The image was not sent because it exceeds the server size limit.',
        'The image was not sent because it exceeds the server size limit.'],
    ['The message was not sent because the room is over its traffic limit; send it again in a moment.',
        'The message was not sent because the room is over its traffic limit; send it again in a moment.'],
    ['The image was not sent because the room is over its traffic limit; send it again in a moment.',
        'The image was not sent because the room is over its traffic limit; send it again in a moment.'],
]);

function relayErrorBanner(relayText) {
    return (typeof relayText === 'string' && RELAY_ERROR_BANNERS.get(relayText))
        || 'The server reported an error.';
}
window.ROOM_CONFIG = {
    roomId: urlParams.get('room')
    // roomType, ttlMinutes, maxParticipants will be set by server via WebSocket
};

// app.js relies on two globals that other classic scripts define:
// isAllowedImageMimeType from crypto.js (the one audited image allowlist,
// enforced on both encrypt and decrypt) and generateNickname from
// nicknames.js. chat.html loads both first. If either is missing, fail here
// and now: a ReferenceError raised later inside the decrypt path would be
// caught by handleSecurityError and reported as message tampering, which is
// the wrong diagnosis and, for the image path, a silently rejected image.
for (const [name, source] of [
    ['isAllowedImageMimeType', 'crypto.js'],
    ['generateNickname', 'nicknames.js'],
]) {
    if (typeof globalThis[name] !== 'function') {
        throw new Error(`app.js requires ${source} to be loaded first (${name} is missing)`);
    }
}

// Validate room ID is present
if (!window.ROOM_CONFIG.roomId) {
    alert('⚠️ Room ID missing in URL. Redirecting to homepage...');
    window.location.href = '/static/index.html';
}

document.addEventListener('alpine:init', () => {
    Alpine.store('chatRoom', {
        // Configuration (will be populated from server via WebSocket)
        roomId: window.ROOM_CONFIG.roomId,
        roomType: null,              // Will be set by server on 'connected'
        ttlMinutes: null,            // Will be set by server on 'connected'
        maxParticipants: null,       // Will be set by server on 'connected'

        // Connection state
        connected: false,
        connecting: true,
        connectingMessage: 'Connecting...',
        userId: null,
        peerUserId: null,       // UUID of the other participant in 1:1 rooms (null when alone)
        peerNickname: null,     // Derived display name from peerUserId via generateNickname()
        // Group rooms: authenticated MLS roster excluding our own leaf.
        // Entries come only from ratchet-tree signature keys ({ leafIndex,
        // fingerprint, displayName }); relay connection IDs never populate or
        // name this list. 1:1 rooms ignore it.
        groupPeers: [],
        myNickname: null,  // User's own nickname (generated from userId)
        initialized: false,
        wasConnectedBefore: false,  // Track if we've connected at least once (for reconnection detection)
        transportReconnectPending: false,

        // Messages
        messages: [],
        messageHistoryBytes: 0,
        messageHistoryPixels: 0,
        messageInput: '',
        nextMessageId: 0,

        // Participants
        participantCount: 0,

        // Errors
        error: '',
        decryptionError: false,

        // UI
        copied: false,
        // navigator.share exists mostly on mobile, where the browser's own
        // share sheet would send the address-bar URL, which has no key.
        canShare: false,
        // Set once the invite has been copied or shared from this page; the
        // header callout that points at the button goes away for good.
        inviteShared: false,

        // Image sharing
        pendingImage: null,      // {previewUrl, name, size, mimeType, arrayBuffer}
        sendingImage: false,
        fullscreenImage: null,   // URL for fullscreen viewer
        maxImageSize: 300 * 1024,  // Default 300KB, will be overridden by server config
        _incomingImageDecodeQueue: Promise.resolve(),
        _pendingImageDecodeCount: 0,
        _pendingImageDecodeBytes: 0,

        // TTL timer
        timeRemaining: null,
        expiresAt: null,

        // WebSocket Manager
        wsManager: null,

        // Set when a creator tab is found to have lost its group state (page
        // reload or its own invite link re-opened). The composer locks and
        // the page says to create a new room instead of silently minting a
        // second group behind the same link.
        mlsGroupEnded: false,
        // The group trust notice (no SAS ceremony for groups) is shown once
        // per page; dismissing it is a per-tab, in-memory choice.
        groupTrustNoticeDismissed: false,
        // MLS session (only used when roomType === 'group'; null otherwise).
        // The MLSSession wrapper holds the stateful Group, KeyPackage
        // bundle and dispatches incoming `mls` envelopes.
        mlsSession: null,
        mlsReady: false,   // true once we've joined (creator after commit, joiner after welcome)
        // Ordered group departures received before MLSSession startup. The
        // control cursor may advance once they are durably retained here; the
        // creator drains them into session tombstones at `mlssync`.
        mlsPendingDepartures: [],
        // True only after the server's ordered MLS control replay reaches its
        // authenticated resume cursor. Crypto state may exist while false,
        // but application sending remains disabled.
        mlsTransportSynced: false,
        mlsRosterValid: false,
        // Our own authenticated ratchet-tree identity. Null while a joiner is
        // only connected to the relay but not yet admitted by a Welcome.
        mlsSelfIdentity: null,
        // Captured at init() before wsManager.connect() consumes the creator
        // token from sessionStorage. 'creator' | 'joiner' | null.
        mlsRole: null,
        mlsUpdateTimer: null,  // creator-only PCS rotation interval handle

        // ECDH Key Exchange (for 1:1 rooms with PFS)
        identityManager: null,      // Identity key manager used for authenticated handshakes
        ecdhManager: null,
        ecdhHandshakeStatus: 'none',
        pfsActive: false,
        sas: null,
        sasBackup: null,            // Backup of SAS for reopening verification
        sasVerificationStatus: 'none', // 'none' | 'pending' | 'verified' | 'mismatch' | 'skipped'
        sasMismatchFatal: false,    // Permanently locks composer after SAS mismatch (possible MITM)
        // Set true when the peer's identity key changed AFTER the user had
        // explicitly verified SAS in this session. The user has already
        // committed to verifying, so they can't downgrade to 'skipped' from
        // this state - they must either confirm the new code matches
        // (handleSasVerified) or declare mismatch (handleSasMismatch).
        sasReverifyRequired: false,
        // Audit C-F3: hex of the code awaiting the user's decision, and
        // whether it replaced another undecided code while the modal was up.
        sasPendingCode: null,
        sasCodeChanged: false,
        sasCopied: false,           // For copy button feedback
        pendingECDHKey: null,
        // Set once the person has been told that the peer speaks another
        // handshake version (see handleECDHPublicKey).
        handshakeVersionNoticeShown: false,

        // Encrypted application frames received before the user makes an
        // explicit SAS decision. Keeping ciphertext (rather than decrypted
        // content) out of the UI prevents an unauthenticated peer/server from
        // influencing the conversation before verification or an explicit
        // opt-out. The queue is deliberately bounded to avoid memory DoS.
        pendingSecureMessages: [],
        secureMessageReleaseInProgress: false,
        secureMessageQueueEpoch: 0,
        maxPendingSecureMessages: 32,

        // Emoji picker state
        emojiPickerOpen: false,
        fingerprintPanelOpen: false,   // group rooms: the members' full key fingerprints
        selectedEmojiCategory: 'Smileys',
        emojiCategories: [],   // Will be populated from emojiManager
        currentEmojis: [],     // Current category's emoji

        /**
         * Initialization
         */
        async init() {
            // Prevent double initialization (guards against multiple WebSocket connections)
            if (this.initialized) {
                console.warn('Chat room already initialized, skipping duplicate init()');
                return;
            }
            this.initialized = true;
            this.canShare = typeof navigator !== 'undefined'
                && typeof navigator.share === 'function';

            debugLog('Initializing chat room:', this.roomId);

            // Capture MLS role BEFORE wsManager.connect() - the WS layer
            // clears `ws_token_<roomId>` from sessionStorage on first use
            // (single-use creator token), so reading it later loses the
            // creator signal. Note: we capture unconditionally because
            // `this.roomType` is set later by the server's 'connected'
            // message; checking it here would always see null.
            this.mlsRole = (
                sessionStorage.getItem(`ws_token_${this.roomId}`)
                || sessionStorage.getItem(
                    `ws_creator_bootstrap_${this.roomId}`,
                )
            )
                ? 'creator' : 'joiner';
            const creatorExpectedRoomType = sessionStorage.getItem(
                `ws_room_type_${this.roomId}`,
            );
            debugLog('[MLS] Role captured at init:', this.mlsRole);

            // Best-effort cleanup of decrypted image blob URLs when the tab
            // is closed. Browser GC frees them eventually, but explicit revoke
            // shortens the window in which the references stay enumerable.
            window.addEventListener('beforeunload', (event) => {
                this.cleanupImageBlobs();
                // The creator's MLS group state lives only in this page. A
                // reload silently ends the group's ability to admit or remove
                // anyone (see static/js/mls/README.md, known gaps), so make
                // the browser ask first once there is a group to lose.
                if (this.roomType === 'group'
                    && this.mlsSession
                    && this.mlsSession.role === 'creator'
                    && this.groupPeers.length > 0) {
                    event.preventDefault();
                    event.returnValue = '';
                }
            });

            // Initialize emoji picker categories
            if (window.emojiManager) {
                this.emojiCategories = window.emojiManager.getCategoryNames();
                this.currentEmojis = window.emojiManager.getEmojiForCategory(this.selectedEmojiCategory);
            }

            // Load the encryption key from the URL (bootstrap key)
            const key = await window.cryptoManager.extractKeyFromURL();
            if (!key) {
                this.error = '⚠️ This link has no encryption key. It was probably copied from '
                    + 'the address bar, which hides the key on purpose. Ask whoever invited '
                    + 'you to press "Copy invite link" in the room and send you that link.';
                this.connecting = false;
                return;
            }

            // Room expiration will be calculated when server sends ttlMinutes via WebSocket
            // Start timer interval (will update when expiresAt is set)
            setInterval(() => {
                this.updateTimeRemaining();
            }, 1000);

            // Initialize WebSocket
            const invitePinsGroup = Boolean(
                window.cryptoManager.mlsExpectedGroupId
                && window.cryptoManager.mlsExpectedCreatorKeyHash,
            );
            const expectedRoomType = invitePinsGroup
                ? 'group'
                : (creatorExpectedRoomType === 'group'
                    || creatorExpectedRoomType === 'onetoone'
                    ? creatorExpectedRoomType : null);
            this.wsManager = new WebSocketManager(this.roomId, {
                expectedRoomType,
            });

            this.wsManager.onConnected = async () => {
                // Detect if this is a reconnection (vs initial connection)
                const isReconnection = this.wasConnectedBefore;
                this.wasConnectedBefore = true;
                this.transportReconnectPending = isReconnection;

                this.connected = true;
                this.connecting = false;
                this.error = '';

                // Secure-protocol recovery waits for the server's Connected
                // frame. That frame authenticates whether the relay identity
                // was resumed and supplies the current user_id; restarting a
                // handshake here would race ahead using stale routing state.
            };

            this.wsManager.onDisconnected = () => {
                this.connected = false;
                this.connecting = false;
                if (this.roomType === 'group') {
                    this.mlsTransportSynced = false;
                    this.mlsReady = false;
                }

                // Warn user about potential message loss if PFS is active
                // Messages sent during disconnection will be lost (ephemeral design)
                if (this.pfsActive) {
                    this.addSystemMessage('⚠️ Connection lost - messages sent during disconnect may be lost');
                }
            };

            this.wsManager.onMessage = (message) =>
                this.handleWebSocketMessage(message);

            this.wsManager.onError = (error) => {
                const msg = error && error.message;
                // Terminal auth/protocol mismatch (v1 gate or subprotocol echo):
                // no auto-reconnect, user must refresh.
                if (msg === 'PROTOCOL_OR_AUTH_FAILURE' || msg === 'PROTOCOL_MISMATCH') {
                    this.error = '⚠️ PinChat has been updated. Please refresh the page.';
                    return;
                }
                if (msg === 'CREATOR_BOOTSTRAP_INVALID'
                    || msg === 'CREATOR_BOOTSTRAP_REJECTED'
                    || msg === 'CREATOR_IDENTITY_MISMATCH'
                    || msg === 'CREATOR_BOOTSTRAP_CURSOR_INVALID') {
                    this.mlsTransportSynced = false;
                    this.mlsReady = false;
                    this._stopMlsUpdateTimer();
                    this.error = '⚠️ The group creator identity could not be recovered safely. '
                        + 'This tab stopped; refresh and create a new room.';
                    return;
                }
                // Transient transport failure after N retries: distinct message
                // ("check network", not "protocol mismatch").
                if (msg === 'CONNECTION_EXHAUSTED') {
                    this.error = '⚠️ Connection lost - please check your network and try again later.';
                    return;
                }
                if (msg === 'ON_CONNECTED_FAILED') {
                    this.error = '⚠️ Internal error establishing secure session. Please refresh.';
                    return;
                }
                if (msg === 'RESUME_REJECTED') {
                    this.mlsReady = false;
                    this.error = this.roomType === 'group'
                        ? '⚠️ Secure group reconnect window expired. Refresh to request a fresh MLS join; the original creator must create a new room.'
                        : '⚠️ Secure reconnect expired. Please refresh to establish a new session.';
                    return;
                }
                if (msg === 'MLS_CONTROL_RESYNC_REQUIRED') {
                    this.mlsTransportSynced = false;
                    this.mlsReady = false;
                    this.error = '⚠️ Secure group replay history is no longer available. '
                        + 'This tab cannot safely continue; refresh and create a new room.';
                    return;
                }
                if (msg === 'MLS_STATE_DESYNC') {
                    this.mlsTransportSynced = false;
                    this.mlsReady = false;
                    this.mlsRosterValid = false;
                    this.mlsSelfIdentity = null;
                    this.groupPeers = [];
                    this._stopMlsUpdateTimer();
                    this.error = '⚠️ An authenticated group update could not be applied. '
                        + 'This session stopped before acknowledging it; refresh and create a new room.';
                    return;
                }
                if (msg === 'INBOUND_QUEUE_OVERFLOW') {
                    this.mlsTransportSynced = false;
                    this.mlsReady = false;
                    this._stopMlsUpdateTimer();
                    this.error = '⚠️ Incoming traffic exceeded the browser safety budget. '
                        + 'The connection was stopped instead of dropping ordered secure state.';
                    return;
                }
                if (msg === 'RESUME_TOKEN_INVALID') {
                    this.mlsReady = false;
                    this.error = '⚠️ Server returned an invalid reconnect credential. Connection stopped.';
                    return;
                }
                if (msg === 'ROOM_PROTOCOL_VIOLATION') {
                    this.mlsReady = false;
                    this.error = '⚠️ The relay sent a message for the wrong room protocol. Connection stopped.';
                    return;
                }
                this.error = '⚠️ Connection error. Retrying automatically...';
            };

            this.wsManager.onTerminalSecurityFailure = (reason) => {
                this.mlsTransportSynced = false;
                this.mlsReady = false;
                this.mlsRosterValid = false;
                this.mlsSelfIdentity = null;
                this.groupPeers = [];
                this._stopMlsUpdateTimer();
                if (this.mlsSession) {
                    this.mlsSession.destroy(
                        `terminal relay/transport failure: ${reason}`,
                    );
                    this.mlsSession = null;
                }
            };

            this.wsManager.onResumeRejected = () => this.roomType !== 'group';

            this.wsManager.onPowProgress = (attempts) => {
                if (attempts === 0) {
                    this.connectingMessage = 'Computing challenge...';
                } else if (attempts === -1) {
                    this.connectingMessage = '✓ Challenge solved, connecting...';
                } else {
                    this.connectingMessage = `Computing... (${Math.floor(attempts / 100000) * 100}k attempts)`;
                }
            };

            // Connect
            this.wsManager.connect();
        },

        /**
         * Handles incoming WebSocket messages
         */
        async handleWebSocketMessage(message) {
            switch (message.type) {
                case 'connected':
                    const stableOneToOneResume = message.resumed === true
                        && message.user_id === this.userId;
                    // MLS state is bound to both the authenticated leaf and
                    // this stable relay identity. A reconnect must explicitly
                    // reclaim the same ID; silently accepting a fresh one would
                    // cause peers to Remove the old leaf while this tab keeps
                    // using its stale epoch state.
                    if (this.userId && message.room_type === 'group'
                        && (message.user_id !== this.userId || message.resumed !== true)) {
                        this.mlsReady = false;
                        this.error = '⚠️ Group relay identity was not resumed safely. Refresh to rejoin.';
                        if (this.wsManager) {
                            this.wsManager.disconnectWithError(
                                1008, 'Group relay identity changed during reconnect',
                            );
                        }
                        return;
                    }
                    if (message.room_type === 'group') {
                        this.mlsTransportSynced = false;
                        this.mlsReady = false;
                    }
                    this.userId = message.user_id;
                    this.myNickname = generateNickname(message.user_id).display;  // Generate user's own nickname
                    this.participantCount = message.participant_count;

                    // Override URL parameters with validated values from server
                    // This prevents URL spoofing attacks where an attacker modifies
                    // type/ttl/max parameters to trigger unintended behavior (e.g., ECDH in group rooms)
                    if (message.room_type) {
                        debugLog('[SECURITY] Using validated room_type from server:', message.room_type);
                        this.roomType = message.room_type;
                    }
                    if (message.ttl_minutes) {
                        debugLog('[SECURITY] Using validated ttl_minutes from server:', message.ttl_minutes);
                        this.ttlMinutes = message.ttl_minutes;
                        // Calculate expiration based on server's created_at timestamp (not client connection time)
                        // This ensures countdown is accurate even if client joins late
                        if (message.created_at) {
                            const createdAtMs = new Date(message.created_at).getTime();
                            this.expiresAt = createdAtMs + (this.ttlMinutes * 60 * 1000);
                            debugLog('[COUNTDOWN] Using server created_at:', message.created_at, '-> expires at:', new Date(this.expiresAt).toISOString());
                        } else {
                            // Fallback to client time if created_at not provided (backwards compatibility)
                            this.expiresAt = Date.now() + (this.ttlMinutes * 60 * 1000);
                            console.warn('[COUNTDOWN] No created_at from server, using client time as fallback');
                        }
                    }
                    if (message.max_participants) {
                        debugLog('[SECURITY] Using validated max_participants from server:', message.max_participants);
                        this.maxParticipants = message.max_participants;
                    }
                    if (Number.isSafeInteger(message.max_image_size) && message.max_image_size > 0) {
                        this.maxImageSize = Math.min(
                            MAX_ROOM_IMAGE_BYTES,
                            Math.max(MIN_ROOM_IMAGE_BYTES, message.max_image_size),
                        );
                        debugLog('[CONFIG] Max image size from server:', this.formatFileSize(this.maxImageSize));
                    }

                    // A resumed 1:1 socket keeps its ratchet and SAS decision.
                    // The peer receives no leave/join on stable resume and
                    // cannot participate in a unilateral handshake restart.
                    // Only fresh admission needs new keys, after userId has
                    // been updated for the new AEAD sender binding.
                    if (this.transportReconnectPending
                        && message.room_type === 'onetoone' && this.pfsActive
                        && !stableOneToOneResume) {
                        debugLog('[RECONNECT] Fresh relay admission -> restarting 1:1 handshake');
                        await this.restartECDHHandshake();
                    }
                    this.transportReconnectPending = false;

                    // Group MLSSession startup is deliberately deferred to
                    // the ordered `mlssync` marker. On resume, every missed
                    // Proposal/Commit/Welcome must be applied before this tab
                    // is allowed to publish new control or application data.

                    // Use the validated room type for ECDH logic
                    if (this.roomType === 'onetoone' && this.participantCount === 2) {
                        // Reset ECDH status if it was stuck on 'aborted' from previous failed handshake
                        if (this.ecdhHandshakeStatus === 'aborted') {
                            debugLog('[ECDH] Resetting status from aborted to none (room ready again)');
                            this.ecdhHandshakeStatus = 'none';
                        }

                        // Start handshake if not already started
                        if (this.ecdhHandshakeStatus === 'none') {
                            debugLog('[ECDH] Second participant joined -> starting handshake');
                            await this.startECDHHandshake();
                        }
                    }
                    break;

                case 'ecdh_public_key':
                    await this.handleECDHPublicKey(message);
                    break;

                case 'mls':
                    // Group-room MLS envelope. Ignore our own echoes except
                    // the exact locally-pending Commit: that echo is the
                    // relay ACK which atomically installs the candidate MLS
                    // epoch and (for Add) releases its Welcome.
                    if (this.mlsSession) {
                        const isOwnEnvelope = message.sender_id === this.userId;
                        const isPendingCommitAck
                            = this.mlsSession.shouldHandleOwnEnvelope(message);
                        if (isOwnEnvelope && !isPendingCommitAck) break;
                        try {
                            await this.mlsSession.onRelayEnvelope(message);
                        } catch (err) {
                            console.error('[MLS] Failed to process envelope:', err);
                            this.error = '⚠️ Group crypto error: ' + err.message;
                            // Every ordered MLS failure must reach the
                            // transport queue. Typed deterministic rejections
                            // are ACKed there; transient or unexpected errors
                            // retain the cursor and consume the bounded replay
                            // budget instead of being silently acknowledged.
                            throw err;
                        }
                    }
                    break;

                case 'mlssync':
                    if (this.roomType !== 'group') break;
                    await this._ensureMlsSession();
                    while (this.mlsSession
                        && this.mlsPendingDepartures.length > 0) {
                        const senderId = this.mlsPendingDepartures[0];
                        await this.mlsSession.requestRemovalAfterLivenessCheck(senderId);
                        this.mlsPendingDepartures.shift();
                    }
                    if (this.mlsSession) {
                        await this.mlsSession.flushDeferredMembershipChanges();
                    }
                    this.mlsTransportSynced = true;
                    this.mlsReady = Boolean(
                        this.mlsSession
                        && this.mlsSession.state === 'joined'
                        && this.mlsRosterValid,
                    );
                    if (this.mlsReady) this._startMlsUpdateTimer();
                    break;

                case 'mlsrejected':
                    if (message.retry_after_secs > 0 && this.wsManager) {
                        this.wsManager.deferPendingMlsControl(
                            message.commit_ref,
                            message.retry_after_secs,
                        );
                    }
                    if (this.mlsSession) {
                        await this.mlsSession.onTransportRejection(message);
                    }
                    break;

                // NOTE: dh_ratchet message type removed - Signal Protocol
                // DH ratchet now happens automatically when receiving a message
                // with a new DH public key in the header

                case 'message':
                    if (message.sender_id !== this.userId) {
                        await this.handleIncomingMessage(message);
                    }
                    break;

                case 'image':
                    if (message.sender_id !== this.userId) {
                        await this.handleIncomingImage(message);
                    }
                    break;

                case 'userjoined':
                    this.participantCount = message.participant_count;
                    if (message.user_id !== this.userId) {
                        this.addSystemMessage(this.roomType === 'group'
                            ? '👋 A relay participant connected; waiting for MLS authentication'
                            : '👋 A participant joined the chat');
                    }

                    // In 1:1 rooms the relay identifier is bound into the
                    // authenticated handshake and remains the UI nickname
                    // seed. Group identities come only from MLSSession roster
                    // events after the ratchet tree has been authenticated.
                    if (this.roomType === 'onetoone'
                        && message.user_id && message.user_id !== this.userId) {
                        this.peerUserId = message.user_id;
                        this.peerNickname = generateNickname(message.user_id).display;
                    }

                    if (this.roomType === 'onetoone' && this.participantCount === 2) {
                        // Reset ECDH status if it was stuck on 'aborted' from previous failed handshake
                        if (this.ecdhHandshakeStatus === 'aborted') {
                            debugLog('[ECDH] Resetting status from aborted to none (room ready again)');
                            this.ecdhHandshakeStatus = 'none';
                        }

                        // Start handshake if not already started
                        if (this.ecdhHandshakeStatus === 'none') {
                            debugLog('[ECDH] Other participant joined -> starting handshake');
                            await this.startECDHHandshake();
                        }
                    }

                    // Group rooms: spin up / announce presence once the
                    // session exists. Joiner publishes its KeyPackage on
                    // first start; creator starts listening at connect.
                    if (this.roomType === 'group'
                        && this.mlsTransportSynced
                        && message.user_id !== this.userId) {
                        await this._ensureMlsSession();
                    }
                    break;

                case 'userleft':
                    this.participantCount = message.participant_count;
                    if (message.user_id !== this.userId) {
                        this.addSystemMessage(this.roomType === 'group'
                            ? '👋 The relay reports a participant disconnected; checking whether they are still reachable before changing group membership'
                            : '👋 A participant left the chat');
                    }

                    // Clear peer identity when they actually leave
                    if (message.user_id === this.peerUserId) {
                        this.peerUserId = null;
                        this.peerNickname = null;
                    }
                    if (this.roomType === 'group' && message.user_id) {
                        // Creator-only. `userleft` comes from the relay and
                        // is not authenticated, so it must not drive a Remove
                        // on its own (issue #1). The session challenges the
                        // member over MLS first and removes only if it stays
                        // silent for the grace window. Await the staging so
                        // the ordered relay cursor cannot ACK and forget this
                        // lifecycle event first.
                        if (this.mlsSession) {
                            await this.mlsSession.requestRemovalAfterLivenessCheck(
                                message.user_id,
                            );
                        } else if (!this.mlsPendingDepartures.includes(
                            message.user_id,
                        )) {
                            this.mlsPendingDepartures.push(message.user_id);
                        }
                    }

                    // When participant count drops below 2, cleanup ECDH state
                    if (this.participantCount < 2) {
                        if (this.ecdhHandshakeStatus === 'waiting') {
                            // Handshake was in progress: tear it down, but keep
                            // the identity manager (audit M-1, see
                            // handlePeerDeparted for why).
                            debugLog('[ECDH] Peer left mid-handshake, tearing down (identity retained)');
                            await this.handlePeerDeparted();
                            // Reset status to 'none' so handshake can restart when room becomes ready again
                            this.ecdhHandshakeStatus = 'none';
                        } else if (this.pfsActive) {
                            // PFS was active: tear down the session but keep the
                            // identity, so a peer that comes back is diffed
                            // against the one the user verified rather than
                            // silently re-trusted (audit M-1).
                            debugLog('[ECDH] PFS was active, peer left, retaining identity for re-verify');
                            await this.handlePeerDeparted();
                            this.ecdhHandshakeStatus = 'none';
                            this.sasBackup = null;
                            this.addSystemMessage('⚠️ Secure connection lost (other participant left)');
                        } else if (this.ecdhHandshakeStatus === 'aborted') {
                            // Status was stuck on 'aborted' -> reset to 'none'
                            debugLog('[ECDH] Resetting status from aborted to none (room not ready)');
                            this.ecdhHandshakeStatus = 'none';
                            // Reset to bootstrap key for clean state.
                            // resetToBootstrapKey is async and may throw BOOTSTRAP_KEY_LOST
                            // if the URL fragment is missing; handle it locally so we
                            // don't leave the session in an inconsistent state.
                            try {
                                await window.cryptoManager.resetToBootstrapKey();
                            } catch (e) {
                                if (e && e.message === 'BOOTSTRAP_KEY_LOST') {
                                    this.addSystemMessage('🔒 Cannot reconnect securely - please re-open the original room link.');
                                    this.ecdhHandshakeStatus = 'failed';
                                    if (this.wsManager) this.wsManager.disconnect();
                                } else {
                                    throw e;
                                }
                            }
                            this.sas = null;
                        }
                    }
                    break;

                case 'error':
                    // Audit C-F6: the relay writes this frame's text, so it
                    // is never shown as such. It only selects one of the
                    // banners this client wrote.
                    this.error = relayErrorBanner(message.message);
                    break;

                default:
                    console.warn('Unknown message type:', message.type);
            }
        },

        _messageRetainedBytes(message, explicitBytes = null) {
            if (Number.isSafeInteger(explicitBytes) && explicitBytes >= 0) {
                return explicitBytes + 512;
            }
            let bytes = 512;
            if (typeof message?.text === 'string') {
                bytes += message.text.length * 2;
            }
            if (typeof message?.nickname === 'string') {
                bytes += message.nickname.length * 2;
            }
            return bytes;
        },

        _releaseMessageResources(message, { revokeImage = true } = {}) {
            if (!message) return;
            const retainedBytes = Number.isSafeInteger(message.retainedBytes)
                ? message.retainedBytes : 0;
            this.messageHistoryBytes = Math.max(
                0, this.messageHistoryBytes - retainedBytes,
            );
            const retainedPixels = Number.isSafeInteger(message.retainedPixels)
                ? message.retainedPixels : 0;
            this.messageHistoryPixels = Math.max(
                0, this.messageHistoryPixels - retainedPixels,
            );
            if (revokeImage && message.type === 'image'
                && typeof message.imageUrl === 'string'
                && message.imageUrl.startsWith('blob:')) {
                if (this.fullscreenImage === message.imageUrl) {
                    this.fullscreenImage = null;
                }
                try { URL.revokeObjectURL(message.imageUrl); } catch (_) {}
                message.imageUrl = null;
            }
        },

        _appendMessage(
            message, explicitBytes = null, explicitPixels = 0,
        ) {
            const retainedBytes = this._messageRetainedBytes(
                message, explicitBytes,
            );
            const retainedPixels =
                Number.isSafeInteger(explicitPixels) && explicitPixels >= 0
                    ? explicitPixels : 0;
            const entry = {
                ...message,
                retainedBytes,
                retainedPixels,
            };
            this.messages.push(entry);
            this.messageHistoryBytes += retainedBytes;
            this.messageHistoryPixels += retainedPixels;
            while (this.messages.length > MAX_CHAT_HISTORY_ENTRIES
                || this.messageHistoryBytes > MAX_CHAT_HISTORY_BYTES
                || this.messageHistoryPixels > MAX_CHAT_HISTORY_PIXELS) {
                const expired = this.messages.shift();
                this._releaseMessageResources(expired);
            }
            return entry;
        },

        _removeMessageById(messageId, options = {}) {
            const index = this.messages.findIndex(
                (message) => message.id === messageId,
            );
            if (index === -1) return false;
            const [removed] = this.messages.splice(index, 1);
            this._releaseMessageResources(removed, options);
            return true;
        },

        async _validateImageBlob(blob) {
            if (!(blob instanceof Blob)
                || !isAllowedImageMimeType(blob.type)) {
                throw new Error('unsupported image format');
            }
            let width;
            let height;
            if (typeof createImageBitmap === 'function') {
                const bitmap = await createImageBitmap(blob);
                try {
                    width = bitmap.width;
                    height = bitmap.height;
                } finally {
                    if (typeof bitmap.close === 'function') bitmap.close();
                }
            } else {
                const objectUrl = URL.createObjectURL(blob);
                try {
                    const dimensions = await new Promise((resolve, reject) => {
                        const image = new Image();
                        image.onload = () => resolve({
                            width: image.naturalWidth,
                            height: image.naturalHeight,
                        });
                        image.onerror = () => reject(
                            new Error('image decoder rejected the file'),
                        );
                        image.src = objectUrl;
                    });
                    width = dimensions.width;
                    height = dimensions.height;
                } finally {
                    URL.revokeObjectURL(objectUrl);
                }
            }
            if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height)
                || width < 1 || height < 1
                || width > MAX_IMAGE_DIMENSION
                || height > MAX_IMAGE_DIMENSION
                || width * height > MAX_IMAGE_PIXELS) {
                throw new Error(
                    `image dimensions exceed ${MAX_IMAGE_DIMENSION}px / `
                    + `${MAX_IMAGE_PIXELS} pixels`,
                );
            }
            return { width, height };
        },

        /**
         * Handles an incoming encrypted message
         *
         * Signal Protocol: Message header contains sender's DH public key.
         * If this is a NEW key, decryption will trigger DH ratchet automatically.
         */
        async handleIncomingMessage(message) {
            // 1:1 application data is accepted only after the authenticated
            // handshake is active. During the SAS decision window, retain the
            // encrypted frame without decrypting or rendering it.
            if (this.roomType === 'onetoone' && !this.pfsActive) {
                return;
            }
            if (this.shouldQuarantineSecureMessage()) {
                await this.quarantineSecureMessage('message', message);
                return;
            }
            await this.processIncomingMessage(message);
        },

        /**
         * Decrypts and renders a message that has passed the SAS gate.
         *
         * @param {Object} message - relay frame
         * @param {number} [receivedAt] - local arrival time (ms) of a frame
         *     released from the SAS quarantine; the message-age check is
         *     measured at arrival, not at release (audit C-F4)
         */
        async processIncomingMessage(message, receivedAt) {
            try {
                // Pass header to decryption (contains DH public key for ratchet)
                const { text: plaintext, outOfOrder } = await window.cryptoManager.decryptMessage(
                    message.payload,
                    message.header,  // Signal Protocol header with DH public key
                    this.roomId,
                    message.sender_id,
                    receivedAt
                );

                const isOwn = message.sender_id === this.userId;

                // Generate nickname from sender UUID (for display)
                const nicknameData = generateNickname(message.sender_id);

                this._appendMessage({
                    id: this.nextMessageId++,
                    type: 'message',
                    text: plaintext,
                    timestamp: new Date(), // time of arrival: the relay sends none
                    isOwn: isOwn,
                    nickname: nicknameData.display,        // "Cosmic Fox"
                    senderId: message.sender_id,           // Full UUID (for tooltip)
                    senderTitle: message.sender_id,
                    outOfOrder: outOfOrder === true        // True if a later counter was already seen
                });

                // Scroll to bottom after DOM update
                requestAnimationFrame(() => this.scrollToBottom());

            } catch (error) {
                await this.handleSecurityError(error, message.sender_id);
            }
        },

        /**
         * Sends a message
         *
         * Signal Protocol: DH ratchet now happens automatically on receive.
         * Every message includes the sender's DH public key in the header,
         * allowing the receiver to perform DH ratchet when they see a new key.
         */
        async sendMessage() {
            const text = this.messageInput.trim();
            // Block sending if image upload is in progress (prevents Double Ratchet race condition)
            // isComposerLocked() is also enforced here so programmatic calls
            // cannot bypass the disabled controls while SAS is undecided.
            if (!text || !this.connected || this.sendingImage || this.isComposerLocked()) {
                return;
            }

            // Group room: route through MLSSession. Requires the MLS
            // handshake to have completed ('joined' state).
            if (this.roomType === 'group') {
                if (!this.mlsSession || !this.mlsReady) {
                    this.error = '⚠️ Secure group not yet ready. Please wait.';
                    return;
                }
                const ownIdentity = this.mlsSelfIdentity;
                if (!ownIdentity) {
                    this.error = '⚠️ Authenticated MLS self identity is unavailable.';
                    return;
                }
                let localMessageId = null;
                try {
                    localMessageId = this.nextMessageId++;
                    this._appendMessage({
                        id: localMessageId,
                        type: 'message',
                        text,
                        timestamp: new Date(),
                        isOwn: true,
                        nickname: ownIdentity.displayName,
                        senderFingerprint: ownIdentity.fingerprint,
                        senderTitle: this.mlsIdentityTitle(ownIdentity),
                    });
                    this.messageInput = '';
                    requestAnimationFrame(() => this.scrollToBottom());
                    await this.mlsSession.sendMessage(text);
                } catch (error) {
                    console.error('[MLS] Failed to send:', error);
                    if (localMessageId !== null) {
                        this._removeMessageById(localMessageId);
                    }
                    this.messageInput = text;
                    this.error = '⚠️ Unable to send the group message: ' + error.message;
                }
                return;
            }

            let localMessageId = null;
            try {
                localMessageId = this.nextMessageId++;
                this._appendMessage({
                    id: localMessageId,
                    type: 'message',
                    text: text,
                    timestamp: new Date(),
                    isOwn: true,
                    nickname: this.myNickname,  // Add user's own nickname
                    senderId: this.userId,       // Full UUID for 1:1 routing
                    senderTitle: this.userId,
                });

                this.messageInput = '';

                // Scroll to bottom after DOM update
                requestAnimationFrame(() => this.scrollToBottom());

                // Encrypt message - returns {payload, header}
                // Header contains DH public key for receiver's DH ratchet
                const encrypted = await window.cryptoManager.encryptMessage(
                    text,
                    this.roomId,
                    this.userId
                );

                // Send message with header (Signal Protocol)
                const sent = this.wsManager.send({
                    type: 'message',
                    payload: encrypted.payload,
                    header: encrypted.header  // Contains DH public key
                });

                if (!sent) {
                    this._removeMessageById(localMessageId);
                    this.messageInput = text;
                    this.error = '⚠️ Unable to send the message. Please try again.';
                }

            } catch (error) {
                console.error('Failed to send message:', error);
                if (localMessageId !== null) {
                    this._removeMessageById(localMessageId);
                }
                this.messageInput = text;
                this.error = '⚠️ Error encrypting the message.';
            }
        },

        /**
         * Initialise the MLSSession on first use for a group room. Role
         * was captured at init() time - WebSocketManager.connect() wipes
         * the ws_token side-channel on first use, so reading it here would
         * always resolve to 'joiner'.
         *
         * Idempotent - safe to call from 'connected' and 'userjoined'.
         */
        async _ensureMlsSession() {
            if (this.mlsSession || this.mlsGroupEnded) return;

            const role = this.mlsRole || 'joiner';

            // Bind MLS to the URL invite fragment via the derived PSK.
            // Without this, MLS would happily admit any party who can
            // talk to the relay; with it, the AES-GCM tag on every
            // Welcome and the commit_secret derivation depend on the
            // joiner having the same fragment as the creator.
            const pskSecret = window.cryptoManager
                ? window.cryptoManager.mlsPskSecret
                : null;
            if (!pskSecret) {
                this.error = '⚠️ MLS bootstrap PSK missing - cannot start group session securely';
                return;
            }

            const expectedGroupId = window.cryptoManager
                ? window.cryptoManager.mlsExpectedGroupId
                : null;
            const expectedCreatorKeyHash = window.cryptoManager
                ? window.cryptoManager.mlsExpectedCreatorKeyHash
                : null;
            if (role === 'joiner' && (!expectedGroupId || !expectedCreatorKeyHash)) {
                this.error = '⚠️ Group invite is missing its authenticated creator pins. '
                    + 'Ask the creator to press "Copy invite link" in the room and resend '
                    + 'that link; a URL taken from the address bar does not work.';
                return;
            }
            if (role === 'creator' && expectedGroupId && expectedCreatorKeyHash) {
                // A creator arrives from the homepage with a bare key fragment;
                // the group pins are attached to it only after this tab has
                // minted the group. Pins already present on a creator start
                // therefore mean the page was reloaded (or its own invite link
                // re-opened) and the group state that lived in it is gone.
                // Minting a fresh group here would split the room in two: the
                // link already shared rejects new joiners and the existing
                // members can no longer read the creator. Stop instead and say
                // so; the creator role in sessionStorage is intentionally not
                // enough to resume a group (static/js/mls/README.md).
                this.mlsGroupEnded = true;
                this.mlsReady = false;
                this._stopMlsUpdateTimer();
                this.error = '⚠️ This tab created the group and was reloaded. '
                    + 'The group keys lived only in the page, so this group has ended: '
                    + 'members still connected can read each other, but nobody can join '
                    + 'or be removed. Create a new room and share its link.';
                return;
            }

            const self = this;
            const session = new window.MLSSession({
                role,
                send: (envelope) => self.wsManager.send(envelope),
                cancelPendingControl: (envelope) =>
                    self.wsManager.cancelPendingMlsControl(envelope),
                onEvent: (event) => self._handleMlsEvent(event),
                pskSecret,
                expectedGroupId,
                expectedCreatorKeyHash,
                relaySenderId: this.userId,
            });
            try {
                await session.start();
                if (role === 'creator') {
                    const pins = session.bootstrapPins;
                    if (!pins) {
                        throw new Error('creator failed to produce MLS bootstrap pins');
                    }
                    window.cryptoManager.setMlsBootstrapPins(
                        pins.groupId, pins.creatorKeyHash,
                    );
                }
                this.mlsSession = session;
                debugLog('[MLS] Session started, role=', role);
            } catch (err) {
                console.error('[MLS] Failed to start session:', err);
                this.error = '⚠️ Unable to start the group session: ' + err.message;
            }
        },

        /**
         * PCS cadence (every 10 minutes): the creator re-keys its own
         * path with a path-only Commit that also folds in any pending
         * member Update proposals; each member periodically proposes an
         * Update that re-keys its own leaf (the fresh key an attacker who
         * compromised the old leaf key does not hold). Together these
         * heal both epoch-secret leakage and per-member leaf compromise.
         *
         * The session methods no-op off-role / before joined, so the
         * timer is safe to leave running. Jitter avoids every member
         * proposing on the same tick.
         */
        _startMlsUpdateTimer() {
            if (this.mlsUpdateTimer) return;
            if (!this.mlsSession) return;
            const BASE_MS = 10 * 60 * 1000;
            const jitter = () => BASE_MS + Math.floor(Math.random() * 60 * 1000);
            const self = this;
            const tick = () => {
                if (self.mlsSession && self.connected
                    && self.mlsTransportSynced && self.mlsReady) {
                    if (self.mlsSession.role === 'creator') {
                        void self.mlsSession.commitUpdate();
                    } else {
                        void self.mlsSession.proposeUpdate();
                    }
                }
                self.mlsUpdateTimer = setTimeout(tick, jitter());
            };
            this.mlsUpdateTimer = setTimeout(tick, jitter());
        },

        _stopMlsUpdateTimer() {
            if (!this.mlsUpdateTimer) return;
            clearTimeout(this.mlsUpdateTimer);
            this.mlsUpdateTimer = null;
        },

        _handleMlsEvent(event) {
            switch (event.kind) {
                case 'roster': {
                    const members = Array.isArray(event.members) ? event.members : [];
                    const fingerprints = new Set();
                    const leafIndices = new Set();
                    const valid = Number.isInteger(event.myLeafIndex)
                        && members.every((member) => {
                            if (!this.isValidMlsIdentity(member, member?.leafIndex)
                                || member.isSelf !== (member.leafIndex === event.myLeafIndex)
                                || fingerprints.has(member.fingerprint)
                                || leafIndices.has(member.leafIndex)) return false;
                            fingerprints.add(member.fingerprint);
                            leafIndices.add(member.leafIndex);
                            return true;
                        });
                    const selfIdentity = members.find(
                        (member) => member.leafIndex === event.myLeafIndex
                            && member.isSelf === true,
                    );
                    if (!valid || !selfIdentity) {
                        this.mlsReady = false;
                        this.mlsRosterValid = false;
                        this.mlsSelfIdentity = null;
                        this.groupPeers = [];
                        this.error = '⚠️ Authenticated MLS roster is malformed';
                        break;
                    }
                    this.mlsRosterValid = true;
                    this.mlsSelfIdentity = { ...selfIdentity };
                    this.groupPeers = members
                        .filter((member) => member.leafIndex !== event.myLeafIndex)
                        .map((member) => ({
                            leafIndex: member.leafIndex,
                            fingerprint: member.fingerprint,
                            shortFingerprint: member.shortFingerprint,
                            displayName: member.displayName,
                            nickname: member.displayName,
                            isCreator: member.isCreator === true,
                            identityTitle: this.mlsIdentityTitle(member),
                        }));
                    break;
                }
                case 'keypackage-published':
                    this.addSystemMessage('🔑 KeyPackage published; waiting for Welcome...');
                    break;
                case 'welcome-sent':
                    if (!this.mlsRosterValid) {
                        this.mlsReady = false;
                        this.error = '⚠️ Secure group established without an authenticated roster';
                        break;
                    }
                    this.mlsReady = this.mlsTransportSynced;
                    if (!this.mlsReady) break;
                    this.addSystemMessage('✅ Secure group established');
                    this.addSystemMessage(
                        'ℹ️ Keep this tab open: the group lives in this page. If you reload or close it, no one can join or be removed until a new room is created',
                    );
                    this._startMlsUpdateTimer();
                    break;
                case 'update-committed':
                    // Periodic PCS rotation; intentionally silent in the
                    // chat (a system message every interval would be noise).
                    debugLog('[MLS] Path re-keyed (Update commit), epoch', event.epoch);
                    break;
                case 'joined':
                    if (!this.mlsRosterValid) {
                        this.mlsReady = false;
                        this.error = '⚠️ Joined group without an authenticated roster';
                        break;
                    }
                    this.mlsReady = this.mlsTransportSynced;
                    if (!this.mlsReady) break;
                    this.addSystemMessage('✅ Joined secure group');
                    this._startMlsUpdateTimer();
                    break;
                case 'update-proposed':
                    debugLog('[MLS] Sent self Update proposal (PCS)');
                    break;
                case 'update-proposal-received':
                    debugLog('[MLS] Buffered member Update proposal, leaf', event.senderLeafIndex);
                    break;
                case 'message': {
                    const identity = event.senderIdentity;
                    if (!this.isValidMlsIdentity(
                        identity, event.senderLeafIndex,
                    )) {
                        this.error = '⚠️ MLS message omitted its authenticated sender identity';
                        break;
                    }
                    if (event.attributionWarning) {
                        this.addSystemMessage('🔐 Security warning: relay routing ID changed for an authenticated MLS member; the displayed key fingerprint is unchanged');
                    }
                    this._appendMessage({
                        id: this.nextMessageId++,
                        type: 'message',
                        text: event.text,
                        timestamp: new Date(),
                        isOwn: false,
                        nickname: identity.displayName,
                        senderFingerprint: identity.fingerprint,
                        senderTitle: this.mlsIdentityTitle(identity),
                        senderLeafIndex: event.senderLeafIndex,
                    });
                    requestAnimationFrame(() => this.scrollToBottom());
                    break;
                }
                case 'image': {
                    const identity = event.senderIdentity;
                    if (!this.isValidMlsIdentity(
                        identity, event.senderLeafIndex,
                    )) {
                        this.error = '⚠️ MLS image omitted its authenticated sender identity';
                        break;
                    }
                    if (event.attributionWarning) {
                        this.addSystemMessage('🔐 Security warning: relay routing ID changed for an authenticated MLS member; the displayed key fingerprint is unchanged');
                    }
                    this._queueIncomingMlsImage(event, identity);
                    break;
                }
                case 'commit-applied':
                    if (event.removedLeafIndex !== null
                        && event.removedLeafIndex !== undefined) {
                        this.addSystemMessage('🔁 A participant was removed; group re-keyed');
                    }
                    break;
                case 'liveness-check-started':
                    this.addSystemMessage(
                        `🔎 Verifying a reported departure over the encrypted channel (${Math.round(event.graceMs / 1000)}s)`,
                    );
                    break;
                case 'liveness-confirmed':
                    // The relay said this member left; the member just proved
                    // otherwise with an authenticated message. Membership is
                    // unchanged and the user should know the relay was wrong.
                    this.addSystemMessage(
                        '🔐 Security notice: the relay reported a departure for a member who is still reachable; no one was removed',
                    );
                    break;
                case 'liveness-timeout':
                    this.addSystemMessage(
                        '⏱️ A reported departure went unanswered; removing the member and re-keying',
                    );
                    break;
                case 'remove-committed':
                    this.addSystemMessage('🔁 Group re-keyed (departing member removed)');
                    break;
                case 'removed':
                    this._stopMlsUpdateTimer();
                    this.mlsReady = false;
                    this.mlsRosterValid = false;
                    this.mlsSelfIdentity = null;
                    this.groupPeers = [];
                    this.addSystemMessage('🔒 You were removed from this secure group');
                    this.error = '⚠️ You were removed from this group. Sending is disabled.';
                    break;
                case 'desynced':
                    this._stopMlsUpdateTimer();
                    this.mlsTransportSynced = false;
                    this.mlsReady = false;
                    this.mlsRosterValid = false;
                    this.mlsSelfIdentity = null;
                    this.groupPeers = [];
                    this.error = '⚠️ ' + event.reason;
                    break;
                case 'error':
                    console.error('[MLS]', event.reason);
                    if (event.fatalIdentity === true) {
                        this.mlsReady = false;
                        this.mlsRosterValid = false;
                        this.mlsSelfIdentity = null;
                        this.groupPeers = [];
                    }
                    this.error = '⚠️ ' + event.reason;
                    break;
            }
        },

        async _appendIncomingMlsImage(event, identity) {
            try {
                if (!(event.data instanceof Uint8Array)
                    || event.data.byteLength > this.maxImageSize) {
                    throw new Error('decrypted MLS image exceeds the room size limit');
                }
                const blob = new Blob(
                    [event.data], { type: event.mimeType },
                );
                const dimensions = await this._validateImageBlob(blob);
                const imageUrl = URL.createObjectURL(blob);
                this._appendMessage({
                    id: this.nextMessageId++,
                    type: 'image',
                    imageUrl,
                    timestamp: new Date(),
                    isOwn: false,
                    nickname: identity.displayName,
                    senderFingerprint: identity.fingerprint,
                    senderTitle: this.mlsIdentityTitle(identity),
                    senderLeafIndex: event.senderLeafIndex,
                }, blob.size, dimensions.width * dimensions.height);
                requestAnimationFrame(() => this.scrollToBottom());
            } catch (error) {
                console.error('[MLS] Rejected image payload:', error);
                this.error = '⚠️ Rejected unsafe or oversized group image.';
            }
        },

        _queueIncomingMlsImage(event, identity) {
            const byteLength = event?.data instanceof Uint8Array
                ? event.data.byteLength : -1;
            if (byteLength < 0 || byteLength > this.maxImageSize
                || this._pendingImageDecodeCount
                    >= MAX_PENDING_IMAGE_DECODES
                || this._pendingImageDecodeBytes + byteLength
                    > MAX_PENDING_IMAGE_DECODE_BYTES) {
                this.error = '⚠️ Incoming group image decode queue is full.';
                return false;
            }

            // MLSSession emits a view into its authenticated plaintext.
            // Copy only after passing the quota so the asynchronous browser
            // decoder owns a stable, bounded buffer.
            const queuedEvent = {
                ...event,
                data: Uint8Array.from(event.data),
            };
            const queuedIdentity = { ...identity };
            this._pendingImageDecodeCount += 1;
            this._pendingImageDecodeBytes += byteLength;
            const decodeTask = this._incomingImageDecodeQueue
                .then(() => this._appendIncomingMlsImage(
                    queuedEvent, queuedIdentity,
                ))
                .finally(() => {
                    this._pendingImageDecodeCount = Math.max(
                        0, this._pendingImageDecodeCount - 1,
                    );
                    this._pendingImageDecodeBytes = Math.max(
                        0, this._pendingImageDecodeBytes - byteLength,
                    );
                });
            this._incomingImageDecodeQueue =
                decodeTask.catch(() => undefined);
            return true;
        },

        /**
         * Handles image file selection
         */
        async handleImageSelect(event) {
            const file = event.target.files[0];
            if (!file) return;

            // Validate file type against the same allowlist crypto.js enforces
            // on both encrypt and decrypt (audit F-1 / L-1). The old test was
            // `startsWith('image/')`, which let image/svg+xml through. Checking
            // here as well as in encryptImage gives the user a specific error
            // at pick time instead of an opaque encryption failure at send.
            if (!isAllowedImageMimeType(file.type)) {
                this.error = '⚠️ Unsupported image type. Use PNG, JPEG, GIF or WebP.';
                return;
            }

            // Validate file size
            if (file.size > this.maxImageSize) {
                this.error = `⚠️ Image too large. Maximum size is ${this.formatFileSize(this.maxImageSize)}.`;
                return;
            }

            try {
                // What is sent is the picture, not what the file says about
                // it: position, time, device and comments are removed here
                // (see image-metadata.js). A file that cannot be cleaned is
                // not sent at all.
                let cleaned;
                try {
                    cleaned = stripImageMetadata(new Uint8Array(await file.arrayBuffer()));
                } catch (error) {
                    if (!(error instanceof ImageMetadataError)) throw error;
                    console.error('Image metadata could not be removed:', error.message);
                    this.error = '⚠️ This image could not be prepared for sending. '
                        + 'Save it again as PNG or JPEG and retry.';
                    event.target.value = '';
                    return;
                }
                // The preview shows, and the size check counts, the bytes
                // that will be sent.
                const outgoing = new Blob([cleaned.bytes], { type: cleaned.mimeType });
                const dimensions = await this._validateImageBlob(outgoing);
                const arrayBuffer = cleaned.bytes.buffer;

                // Build a blob URL for the preview. This replaces the previous
                // FileReader/data URL approach: data: URIs are blocked by our
                // strict CSP (img-src 'self' blob:), while blob: URLs are
                // allowed and avoid the base64 round-trip in memory.
                const previewUrl = URL.createObjectURL(outgoing);

                if (this.pendingImage?.previewUrl) {
                    try {
                        URL.revokeObjectURL(this.pendingImage.previewUrl);
                    } catch (_) {}
                }
                this.pendingImage = {
                    previewUrl,           // blob: URL (CSP-compatible)
                    name: file.name,
                    size: cleaned.bytes.byteLength,
                    mimeType: cleaned.mimeType,
                    arrayBuffer: arrayBuffer,
                    pixelCount: dimensions.width * dimensions.height,
                };

                this.error = '';
            } catch (error) {
                console.error('Failed to read image:', error);
                this.error = '⚠️ Error reading image file.';
            }

            // Reset file input
            event.target.value = '';
        },

        /**
         * Cancels pending image
         */
        cancelImage() {
            // Free the blob URL - the user discarded the preview, no message
            // will reference it. Without this, the underlying File data stays
            // alive until the page unloads.
            if (this.pendingImage && this.pendingImage.previewUrl) {
                try { URL.revokeObjectURL(this.pendingImage.previewUrl); } catch {}
            }
            this.pendingImage = null;
        },

        /**
         * Sends the pending image. For 1:1 rooms this goes through the
         * Double Ratchet path (encryptImage); for group rooms it gets
         * wrapped as an MLS application_data with PAYLOAD_IMAGE tag and
         * delivered via the MLSSession transport.
         */
        async sendImage() {
            if (!this.pendingImage || !this.connected || this.sendingImage || this.isComposerLocked()) {
                return;
            }
            if (this.roomType === 'group' && (!this.mlsSession || !this.mlsReady)) {
                this.error = '⚠️ Secure group not yet ready. Please wait.';
                return;
            }

            this.sendingImage = true;

            // Optimistic UI: append locally before the network round-trip
            // so the sender sees their own image immediately. Use the blob
            // URL (CSP-compliant: img-src forbids data:); the underlying
            // Blob is shared with the preview and freed on tab close or
            // next upload.
            const localImageUrl = this.pendingImage.previewUrl;
            const ownMlsIdentity = this.roomType === 'group'
                ? this.mlsSelfIdentity : null;
            if (this.roomType === 'group' && !ownMlsIdentity) {
                this.sendingImage = false;
                this.error = '⚠️ Authenticated MLS self identity is unavailable.';
                return;
            }
            const localMessageId = this.nextMessageId++;
            this._appendMessage({
                id: localMessageId,
                type: 'image',
                imageUrl: localImageUrl,
                timestamp: new Date(),
                isOwn: true,
                nickname: ownMlsIdentity
                    ? ownMlsIdentity.displayName : this.myNickname,
                senderId: ownMlsIdentity ? null : this.userId,
                senderFingerprint: ownMlsIdentity
                    ? ownMlsIdentity.fingerprint : null,
                senderTitle: ownMlsIdentity
                    ? this.mlsIdentityTitle(ownMlsIdentity) : this.userId,
            }, this.pendingImage.size, this.pendingImage.pixelCount);
            requestAnimationFrame(() => this.scrollToBottom());

            try {
                if (this.roomType === 'group') {
                    await this.mlsSession.sendImage(
                        new Uint8Array(this.pendingImage.arrayBuffer),
                        this.pendingImage.mimeType,
                    );
                } else {
                    const encrypted = await window.cryptoManager.encryptImage(
                        this.pendingImage.arrayBuffer,
                        this.pendingImage.mimeType,
                        this.roomId,
                        this.userId
                    );
                    const sent = this.wsManager.send({
                        type: 'image',
                        payload: encrypted.payload,
                        header: encrypted.header
                    });
                    if (!sent) {
                        // Remove local message on failure - the only reference
                        // to the blob URL goes with it, so revoke to free it.
                        this._removeMessageById(
                            localMessageId, { revokeImage: false },
                        );
                        this.error = '⚠️ Unable to send image. Please try again.';
                        return;
                    }
                }
                // Clear pending image (do NOT revoke previewUrl here on the
                // happy path - it is now owned by the local message entry).
                this.pendingImage = null;
            } catch (error) {
                console.error('Failed to send image:', error);
                // Encrypt threw: drop the local echo only. Do NOT revoke the
                // blob URL here: pendingImage still owns it (it is cleared
                // only on the happy path above), so the composer preview
                // stays usable for a retry.
                this._removeMessageById(
                    localMessageId, { revokeImage: false },
                );
                this.error = '⚠️ Error encrypting image.';
            } finally {
                this.sendingImage = false;
            }
        },

        /**
         * Handles incoming encrypted image message
         */
        async handleIncomingImage(message) {
            if (this.roomType === 'onetoone' && !this.pfsActive) {
                return;
            }
            if (this.shouldQuarantineSecureMessage()) {
                await this.quarantineSecureMessage('image', message);
                return;
            }
            await this.processIncomingImage(message);
        },

        /**
         * Decrypts and renders an image that has passed the SAS gate.
         * `receivedAt` as for processIncomingMessage.
         */
        async processIncomingImage(message, receivedAt) {
            try {
                // Decrypt image data
                const imageData = await window.cryptoManager.decryptImage(
                    message.payload,
                    message.header,
                    this.roomId,
                    message.sender_id,
                    receivedAt
                );
                if (!(imageData.data instanceof Uint8Array)
                    || imageData.data.byteLength > this.maxImageSize) {
                    throw new Error('decrypted image exceeds the room size limit');
                }

                // Create blob URL from decrypted data
                const blob = new Blob([imageData.data], { type: imageData.mimeType });
                const dimensions = await this._validateImageBlob(blob);
                const imageUrl = URL.createObjectURL(blob);

                // Generate nickname from sender UUID
                const nicknameData = generateNickname(message.sender_id);

                this._appendMessage({
                    id: this.nextMessageId++,
                    type: 'image',
                    imageUrl: imageUrl,
                    timestamp: new Date(), // time of arrival: the relay sends none
                    isOwn: false,
                    nickname: nicknameData.display,
                    senderId: message.sender_id,
                    senderTitle: message.sender_id,
                    outOfOrder: imageData.outOfOrder === true
                }, blob.size, dimensions.width * dimensions.height);

                // Scroll to bottom
                requestAnimationFrame(() => this.scrollToBottom());

            } catch (error) {
                await this.handleSecurityError(error, message.sender_id);
            }
        },

        /**
         * Opens image in fullscreen viewer
         */
        openImageFullscreen(imageUrl) {
            this.fullscreenImage = imageUrl;
        },

        /**
         * Formats file size for display
         */
        formatFileSize(bytes) {
            if (bytes < 1024) return bytes + ' B';
            if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
            return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
        },

        isValidMlsIdentity(identity, leafIndex) {
            if (!identity || !Number.isInteger(leafIndex)
                || identity.leafIndex !== leafIndex
                || typeof identity.fingerprint !== 'string'
                || !/^[0-9a-f]{64}$/.test(identity.fingerprint)) return false;
            const short = identity.fingerprint.slice(0, 20)
                .match(/.{1,4}/g).join(' ');
            const isCreator = leafIndex === 0;
            return identity.shortFingerprint === short
                && identity.isCreator === isCreator
                && identity.displayName
                    === `${isCreator ? 'Creator' : 'Member'} · ${short}`;
        },

        /** Full tooltip for an MLS identity; never includes relay metadata. */
        mlsIdentityTitle(identity) {
            if (!identity || !identity.fingerprint) return 'Authenticated MLS member';
            return `Authenticated MLS signature key SHA-256: ${identity.fingerprint}`;
        },

        ownDisplayName() {
            if (this.roomType === 'group') {
                return this.mlsSelfIdentity
                    ? this.mlsSelfIdentity.displayName : 'Authenticating...';
            }
            return this.myNickname || '...';
        },

        ownIdentityTitle() {
            if (this.roomType === 'group') {
                return this.mlsIdentityTitle(this.mlsSelfIdentity);
            }
            return this.userId || '';
        },

        /**
         * The members of a group as the fingerprint panel lists them: this
         * device first, then the others, each with the whole SHA-256
         * fingerprint of the signature key the group authenticated, cut into
         * groups of four for reading aloud. The names in the conversation
         * carry only its first twenty digits, and the whole one was only in
         * a tooltip, which a touch screen cannot show.
         *
         * Built from the validated MLS roster and nothing else: no relay
         * identifier or nickname reaches this list.
         */
        groupFingerprintEntries() {
            if (this.roomType !== 'group' || !this.mlsRosterValid || !this.mlsSelfIdentity) {
                return [];
            }
            const entry = (identity, isSelf) => {
                const role = identity.isCreator === true ? 'Creator' : 'Member';
                return {
                    key: identity.fingerprint,
                    isSelf,
                    role: isSelf ? `You · ${role.toLowerCase()}` : role,
                    groups: String(identity.fingerprint).match(/.{1,4}/g) || [],
                };
            };
            return [
                entry(this.mlsSelfIdentity, true),
                ...this.groupPeers.map((peer) => entry(peer, false)),
            ];
        },

        openFingerprintPanel() {
            // Nothing to show outside an authenticated group; in a one-to-one
            // room identities are settled by the security code instead.
            if (this.groupFingerprintEntries().length === 0) return;
            this.fingerprintPanelOpen = true;
        },

        closeFingerprintPanel() {
            this.fingerprintPanelOpen = false;
        },

        ownAvatarLetter() {
            const name = this.ownDisplayName();
            return name && name !== 'Authenticating...'
                ? name.charAt(0).toUpperCase() : '?';
        },

        securityStatusLabel() {
            if (this.roomType === 'group') {
                return this.mlsReady ? 'MLS · authenticated' : 'MLS · setup';
            }
            const status = this.sasVerificationStatus === 'verified'
                ? 'verified' : (this.pfsActive ? 'encrypted' : 'setup');
            return `protocol v1 · ${status}`;
        },

        authenticatedMemberCount() {
            if (this.roomType !== 'group') return this.participantCount;
            return this.groupPeers.length + (this.mlsSelfIdentity ? 1 : 0);
        },

        /**
         * Adds a system message
         */
        addSystemMessage(text) {
            this._appendMessage({
                id: this.nextMessageId++,
                type: 'system',
                text: text,
                timestamp: new Date()  // Add timestamp to avoid formatTimestamp errors
            });

            requestAnimationFrame(() => this.scrollToBottom());
        },

        /**
         * Handles security errors from message decryption.
         *
         * Async because SIGNATURE_INVALID triggers a full handshake tear-down
         * (`handleECDHAborted(true)`) which is itself async. Callers MUST `await`
         * this method (see handleIncomingMessage / handleIncomingImage).
         */
        async handleSecurityError(error, senderId) {
            // A ReferenceError or TypeError here is a bug in this page, not
            // evidence about the peer. Say so, and do not let it wear the
            // tamper-detection label or trigger the MITM tear-down below.
            if (error instanceof ReferenceError || error instanceof TypeError) {
                console.error('[BUG] Exception in the message path (not a security event):', error);
                this.error = '⚠️ An internal error occurred while processing a message. Reload the page.';
                return;
            }
            console.error('[SECURITY] Message authentication failed:', error);

            // Protocol v1 authenticated ratchet: a signature failure means the
            // peer's current DH pubkey was not signed by the identity we verified.
            // This is either a live MITM or irreversible session corruption.
            // Tear down the session hard and close the WebSocket with 1008
            // (Policy Violation) so the server and logs record the cause.
            // No auto-reconnect: the user must refresh to start a fresh session.
            if (error && error.message === 'SIGNATURE_INVALID') {
                this.addSystemMessage('🚨 Session integrity violated - connection closed');
                this.decryptionError = true;
                try {
                    await this.handleECDHAborted(true);
                } catch (_) { /* already surfaced to user */ }
                this.cleanupImageBlobs();
                if (this.wsManager && typeof this.wsManager.disconnectWithError === 'function') {
                    this.wsManager.disconnectWithError(1008, 'SIGNATURE_INVALID');
                }
                return;
            }

            let warningMessage = '🔐 Security warning: ';

            switch (error.message) {
                case 'REPLAY_DUPLICATE':
                    warningMessage += 'Duplicate message detected (replay attack blocked)';
                    break;
                case 'REPLAY_TOO_OLD':
                    warningMessage += 'Message rejected: it was sent more than 5 minutes before it reached this device (delayed delivery or replay)';
                    break;
                case 'REPLAY_FUTURE':
                    warningMessage += 'Message timestamp from future (clock manipulation detected)';
                    break;
                case 'SENDER_AUTH_FAILED':
                    warningMessage += 'Message authentication failed (sender impersonation or tampering detected)';
                    break;
                case 'UNSUPPORTED_IMAGE_TYPE':
                    warningMessage += 'Image rejected (declared type is not an allowed image format)';
                    break;
                case 'PROTOCOL_MISMATCH':
                    warningMessage += 'Malformed message header (rejected before decryption)';
                    break;
                case 'CHAIN_COUNTER_REGRESSION':
                    warningMessage += 'Ratchet counter went backwards (message rejected)';
                    break;
                default:
                    warningMessage += 'Message could not be verified (possible attack)';
            }

            this.addSystemMessage(warningMessage);
            this.decryptionError = true;
        },

        /**
         * Copies the room link to the clipboard
         */
        /**
         * Rebuild the shareable invite link. Returns null (and sets
         * this.error) when a group invite is not ready yet.
         */
        buildInviteLink() {
            // C-06: the bootstrap secret was moved from window.location.hash
            // to sessionStorage on page load. window.location.href therefore
            // no longer carries the #key=... fragment that recipients need.
            // Reconstruct it from this room's stash (crypto.js binds it to
            // the room ID, audit C-F5). Group links additionally require
            // the creator-generated group_id + creator-key pins; never copy a
            // PSK-only group link because it permits alternative-group joins.
            let link = window.location.href;
            if (window.cryptoManager
                && typeof window.cryptoManager.getInviteFragment === 'function') {
                const fragment = window.cryptoManager.getInviteFragment({
                    requireMlsPins: this.roomType === 'group',
                });
                if (!fragment && this.roomType === 'group') {
                    this.error = '⚠️ Secure group invite is not ready yet. Please wait.';
                    return null;
                }
                if (fragment) {
                    link = window.location.origin + window.location.pathname
                        + window.location.search + fragment;
                }
            }
            return link;
        },

        async copyLink() {
            const link = this.buildInviteLink();
            if (!link) return;

            try {
                await navigator.clipboard.writeText(link);
                this.copied = true;
                this.inviteShared = true;

                setTimeout(() => {
                    this.copied = false;
                }, 2000);

            } catch (error) {
                console.error('Failed to copy link:', error);
                alert('Copy this link:\n\n' + link);
            }
        },

        /**
         * Hand the full invite link to the OS share sheet. Mobile browsers
         * offer "share this page" themselves, but that sends the address-bar
         * URL, which carries no key; this button sends a link that works.
         */
        async shareLink() {
            const link = this.buildInviteLink();
            if (!link) return;
            try {
                await navigator.share({ title: 'PinChat room', url: link });
                this.inviteShared = true;
            } catch (error) {
                // AbortError: the user closed the share sheet. Anything else
                // falls back to the clipboard so the action still succeeds.
                if (!error || error.name !== 'AbortError') {
                    await this.copyLink();
                }
            }
        },

        /**
         * User-initiated reconnect.
         *
         * UX early return: if the session is in terminal auth/protocol state,
         * the banner already asks the user to refresh the page - don't show
         * "Retrying..." or kick connect() (which would be a no-op anyway
         * thanks to the `_fatalAuthFailure` guard in connect()).
         *
         * Otherwise, reset the retry budget so a fresh click after
         * `CONNECTION_EXHAUSTED` gets the full N retries back, not 0.
         */
        reconnect() {
            if (this.wsManager && this.wsManager._fatalAuthFailure) {
                console.warn('Reconnect ignored: session requires page refresh');
                return;
            }
            this.connecting = true;
            this.error = '';
            if (this.wsManager) {
                this.wsManager.reconnectAttempts = 0;
                this.wsManager._connectionExhausted = false;
            }
            this.wsManager.connect();
        },

        /**
         * Scrolls to the bottom of the messages area
         */
        scrollToBottom() {
            const container = document.querySelector('.messages-container');
            if (container) {
                container.scrollTop = container.scrollHeight;
            }
        },

        /**
         * Updates the remaining time
         */
        updateTimeRemaining() {
            // Don't calculate expiration until we receive ttlMinutes from server
            if (!this.expiresAt) {
                return;
            }

            const remaining = this.expiresAt - Date.now();

            if (remaining <= 0) {
                this.timeRemaining = 0;
                this.error = '⚠️ The room has expired.';
                if (this.wsManager) {
                    this.wsManager.disconnect();
                }
            } else {
                this.timeRemaining = remaining;
            }
        },

        /**
         * Formats the remaining time
         */
        formatTime(ms) {
            const totalSeconds = Math.floor(ms / 1000);
            const hours = Math.floor(totalSeconds / 3600);
            const minutes = Math.floor((totalSeconds % 3600) / 60);
            const seconds = totalSeconds % 60;

            if (hours > 0) {
                return `⏱️ ${hours}h ${minutes}m`;
            } else if (minutes > 0) {
                return `⏱️ ${minutes}m ${seconds}s`;
            } else {
                return `⏱️ ${seconds}s`;
            }
        },

        /**
         * Formats a message timestamp
         */
        formatTimestamp(date) {
            if (!(date instanceof Date) || Number.isNaN(date.getTime())) return '';
            const hours = String(date.getHours()).padStart(2, '0');
            const minutes = String(date.getMinutes()).padStart(2, '0');
            return `${hours}:${minutes}`;
        },

        /**
         * Splits the SAS emoji string into an array of grapheme-aware glyphs.
         * Used by the SAS modal to render each emoji into its own <span> via
         * x-for + x-text - keeping all rendering on the safe DOM-text path
         * and never going through x-html.
         */
        sasEmojiArray(emojiString) {
            if (!emojiString) return [];
            return Array.from(emojiString);
        },

        /**
         * Revokes every blob: ObjectURL we created for received images.
         * Called on hard session abort and on page unload so that decrypted
         * image bytes do not linger as enumerable references after the chat
         * is gone.
         */
        cleanupImageBlobs() {
            for (const msg of this.messages) {
                if (msg && msg.type === 'image' && typeof msg.imageUrl === 'string' && msg.imageUrl.startsWith('blob:')) {
                    try {
                        URL.revokeObjectURL(msg.imageUrl);
                    } catch (_) { /* best-effort */ }
                    msg.imageUrl = null;
                }
            }
        },

        /**
         * Starts ECDH handshake for 1:1 rooms
         */
        async startECDHHandshake() {
            // Guard against concurrent/duplicate handshake initialization
            if (this.ecdhHandshakeStatus !== 'none') {
                console.warn('[ECDH] Handshake already started (status:', this.ecdhHandshakeStatus, '), ignoring duplicate call');
                return;
            }

            debugLog('[ECDH] Starting handshake for 1:1 room...');

            try {
                this.ecdhHandshakeStatus = 'waiting';  // Set immediately to prevent race condition

                // Initialize the identity manager and reuse it across reconnects
                if (!this.identityManager) {
                    debugLog('[Identity] Initializing identity key manager...');
                    this.identityManager = new IdentityKeyManager();
                    // Per-room identity (audit C-F2): the key a relay can
                    // recover from header signatures must not link rooms.
                    await this.identityManager.generateIdentityKeypair(this.roomId);
                    debugLog('[Identity] ✅ Identity keypair generated');
                } else {
                    debugLog('[Identity] Reusing existing identity manager (SAS verified:', this.identityManager.isSASVerified(), ')');
                }

                // Initialize ECDH manager with identity manager. The local
                // reference and its numeric id (audit C-F1) let this attempt
                // and its timer tell whether they are still the current
                // handshake: the store is reactive, so comparing the objects
                // themselves would compare proxies.
                const manager = new ECDHKeyExchange(window.cryptoManager.key, this.identityManager);
                const handshakeId = ++ecdhHandshakeSerial;
                manager.handshakeId = handshakeId;
                this.ecdhManager = manager;
                const superseded = () => !this.ecdhManager
                    || this.ecdhManager.handshakeId !== handshakeId;

                await manager.generateKeypair();
                if (superseded()) return;

                // SECURITY: Pass roomId and userId for AAD context binding
                const ecdhResult = await manager.encryptPublicKey(this.roomId, this.userId);
                if (superseded()) return;

                // Serialize AAD context as JSON string (server expects string payload)
                const payloadJson = JSON.stringify(ecdhResult);

                this.wsManager.send({
                    type: 'ecdh_public_key',
                    payload: payloadJson  // JSON string with {version, encryptedEnvelope, timestamp, nonce}
                });

                debugLog('[ECDH] Public key sent with AAD binding, waiting for other participant...');
                this.addSystemMessage('🔐 Establishing secure connection...');

                // Start handshake timeout (30 seconds)
                // If other participant doesn't respond, reset and allow retry.
                // The callback is async because handleECDHAborted is async; the
                // caller (ECDHKeyExchange.startTimeout) is responsible for
                // handling the returned Promise without leaking unhandled
                // rejections.
                manager.startTimeout(async () => {
                    // Audit C-F1: a timer left over from a handshake that was
                    // already discarded must not tear down the session that
                    // replaced it. Only the attempt it was armed for counts.
                    if (superseded()) return;
                    console.warn('[ECDH] ⏱️ Handshake timeout - other participant did not respond');

                    // Clean up state
                    await this.handleECDHAborted();
                    this.ecdhHandshakeStatus = 'none';
                    this.ecdhManager = null;

                    // Notify user
                    this.addSystemMessage('⚠️ Secure connection timeout - other participant may have left');

                    // If still 2 participants, could retry automatically
                    if (this.participantCount === 2) {
                        debugLog('[ECDH] Room still has 2 participants, handshake can be retried manually');
                    }
                });

                // Process pending ECDH key if it arrived while we were initializing
                if (this.pendingECDHKey) {
                    debugLog('[ECDH] Processing pending public key that arrived during initialization...');
                    await this.handleECDHPublicKey(this.pendingECDHKey);
                }

            } catch (error) {
                console.error('[ECDH] Handshake failed:', error);
                await this.handleECDHAborted();
                // Reset to 'none' to allow handshake restart if room becomes ready again
                this.ecdhHandshakeStatus = 'none';
            }
        },

        /**
         * Restarts ECDH handshake after reconnection
         * This ensures both parties resynchronize their Chain Ratchet state
         */
        async restartECDHHandshake() {
            debugLog('[RECONNECT] Restarting ECDH handshake to resynchronize Chain Ratchet...');

            // Frames are bound to the old ratchet state and must never cross a
            // reconnect/rekey boundary.
            this.clearPendingSecureMessages();

            // Check if we had a verified identity before reconnect.
            // Capture the raw bytes (not the CryptoKey) so identity-change
            // detection after reconnect can compare bytes without needing
            // exportKey on a non-extractable key.
            const hadVerifiedIdentity = this.identityManager && this.identityManager.isSASVerified();
            const previousPeerIdentityRaw = this.identityManager && this.identityManager.peerIdentityPublicKeyRaw
                ? new Uint8Array(this.identityManager.peerIdentityPublicKeyRaw)
                : null;

            // Reset crypto state (but NOT identity manager - keep for SAS persistence)
            this.pfsActive = false;
            this.ecdhHandshakeStatus = 'none';
            this.sas = null;
            this.sasBackup = null;
            // Don't reset sasVerificationStatus if we had verified identity - will check peer identity later
            if (!hadVerifiedIdentity) {
                this.sasVerificationStatus = 'none';
            }
            if (this.ecdhManager) {
                this.ecdhManager.clearTimeout();  // audit C-F1, see handleECDHAborted
            }
            this.ecdhManager = null;

            // Keep the identity manager alive for SAS persistence
            // Identity keys persist for the entire session while ephemeral keys are regenerated
            // The peer's identity will be re-verified during handshake
            if (this.identityManager) {
                // Store previous peer identity (raw bytes) to detect MITM on reconnect
                this.identityManager.previousPeerIdentityRaw = previousPeerIdentityRaw;
                debugLog('[RECONNECT] Keeping identity manager alive (SAS verified:', hadVerifiedIdentity, ')');
            }

            // Full reset of ratchet state and re-extract bootstrap key from URL.
            // If the fragment is gone (hostile extension / user navigation),
            // surface a clear message and do NOT attempt a handshake without
            // a bootstrap key.
            try {
                await window.cryptoManager.resetToBootstrapKey();
            } catch (e) {
                if (e && e.message === 'BOOTSTRAP_KEY_LOST') {
                    this.addSystemMessage('🔒 Cannot reconnect securely - please re-open the original room link.');
                    this.ecdhHandshakeStatus = 'failed';
                    if (this.wsManager) this.wsManager.disconnect();
                    return;
                }
                throw e;
            }

            // Clear pending key if any (avoid processing stale keys from before reconnection)
            this.pendingECDHKey = null;

            // Show user feedback
            this.addSystemMessage('🔄 Reconnected - re-establishing secure connection...');

            // Start new handshake if room is ready (1:1 with 2 participants)
            if (this.roomType === 'onetoone' && this.participantCount === 2) {
                await this.startECDHHandshake();
            } else {
                debugLog('[RECONNECT] Room not ready for handshake (roomType:', this.roomType, 'participantCount:', this.participantCount, ')');
            }
        },

        /**
         * Handles received ECDH public key
         */
        async handleECDHPublicKey(message) {
            // Ignore our own ECDH public key echo (server broadcasts to all including sender)
            if (message.sender_id === this.userId) {
                debugLog('[ECDH] Ignoring own public key echo');
                return;
            }

            // Second-joiner path: we never saw a userjoined event for the peer
            // (they were already in the room when we connected). Their sender_id
            // on the ECDH handshake packet is the first authoritative source we
            // have for their identity - record it so the sidebar can show the
            // correct nickname immediately.
            if (!this.peerUserId && message.sender_id) {
                this.peerUserId = message.sender_id;
                this.peerNickname = generateNickname(message.sender_id).display;
            }

            if (this.ecdhHandshakeStatus === 'complete') {
                console.warn('[ECDH] Handshake already complete, ignoring');
                return;
            }

            // Guard: Ignore stale public keys from before reconnection/restart
            // This prevents race condition where old keys arrive after we've reset state
            if (this.ecdhHandshakeStatus === 'none' && !this.ecdhManager) {
                console.warn('[ECDH] Ignoring public key received during handshake restart (state is being reset)');
                return;
            }

            // Guard against receiving key before our own keypair is ready (race condition)
            if (!this.ecdhManager || !this.ecdhManager.ratchetKeyPair) {
                console.warn('[ECDH] Received public key but not ready yet, storing for later processing...');
                this.pendingECDHKey = message;  // Store full message object (includes sender_id)
                return;
            }

            // Clear pending key if any (we're processing it now)
            this.pendingECDHKey = null;

            debugLog('[ECDH] Received other public key');

            try {
                // SECURITY: Parse JSON payload (contains AAD context)
                let payloadData;
                try {
                    payloadData = JSON.parse(message.payload);
                } catch (parseError) {
                    console.error('[ECDH] Failed to parse payload JSON:', parseError);
                    throw new Error('Invalid ECDH message format: payload is not valid JSON');
                }

                // Extract context from parsed payload (handshake envelope).
                // Identity key + signature are now INSIDE the encrypted envelope,
                // not on the wire (header signatures still reveal the identity
                // key within the room; it is per room, see identity.js).
                const { version, encryptedEnvelope, timestamp, nonce } = payloadData;

                // Validate the presence of all fields required for the handshake
                if (typeof version === 'undefined' || !encryptedEnvelope || !timestamp || !nonce) {
                    throw new Error('Invalid ECDH message format: missing version, encryptedEnvelope, timestamp, or nonce');
                }

                // A peer on another release cannot complete the handshake:
                // there is no fallback between versions (v2, up to v0.9.4, is
                // P-256, which this release refuses). decryptPublicKey rejects
                // it below; say why first, once, because nothing else on
                // screen explains a room that never becomes secure. The
                // version field is not authenticated, so this only words a
                // refusal that happens either way.
                const ownVersion = this.ecdhManager.HANDSHAKE_VERSION;
                if (Number.isInteger(version) && version !== ownVersion
                    && !this.handshakeVersionNoticeShown) {
                    this.handshakeVersionNoticeShown = true;
                    this.addSystemMessage(version < ownVersion
                        ? '⚠️ The other participant is on an older version of PinChat. Ask them to reload the page.'
                        : '⚠️ This page is an older version of PinChat than the other participant\'s. Reload it.');
                }

                // Decrypt+authenticate the envelope: AAD binding, transcript
                // signature over both ephemeral keys, and peer identity import.
                // Fails closed on a peer of any other handshake version.
                await this.ecdhManager.decryptPublicKey(
                    encryptedEnvelope,
                    this.roomId,        // Expected room ID
                    message.sender_id,  // Sender's connection ID
                    timestamp,          // Timestamp from sender
                    nonce,              // Nonce from sender
                    version             // Handshake protocol version
                );

                // Peer identity decision (audit C-F1). The SAS verdict is
                // bound to the identity key bytes the user verified, so it is
                // re-evaluated here against the key this handshake carries,
                // however the previous session ended. Membership frames,
                // timers and handshake failures are all relay-influenced; none
                // of them can carry "verified" over to a different key.
                //   - verified key again: the verdict carries over.
                //   - a different key after a verification: a fresh
                //     verification is required, skipping is refused and the
                //     composer stays locked (sasReverifyRequired).
                //   - a different key before any verification: a warning,
                //     then the ordinary first-time prompt.
                const identityManager = this.identityManager;
                const peerIdentityChanged = identityManager.hasPeerIdentityChanged();
                // Single-shot diff against the identity seen before the last
                // departure or reconnect.
                identityManager.previousPeerIdentityRaw = null;
                const peerIdentityRaw = new Uint8Array(identityManager.peerIdentityPublicKeyRaw);
                if (identityManager.isSASVerified()) {
                    debugLog('[SECURITY] Peer presents the verified identity key - SAS verification persists');
                    this.sasReverifyRequired = false;
                } else if (identityManager.hasVerifiedPeerIdentity()) {
                    console.warn('[SECURITY] Peer identity key differs from the verified one - forcing re-verify');
                    this.sasReverifyRequired = true;
                    this.addSystemMessage('⚠️ Contact\'s identity key changed since verification - please confirm the new security code before continuing');
                } else if (peerIdentityChanged) {
                    console.warn('[SECURITY] Peer identity key changed (pre-verification) - verification required');
                    this.addSystemMessage('⚠️ WARNING: Contact\'s identity key changed! Please re-verify the security code.');
                }

                // Deriva raw key material (Uint8Array, non CryptoKey)
                const sessionKeyMaterial = await this.ecdhManager.deriveSessionKey();

                // Determine role: lexicographically smaller sender_id becomes initiator
                // This ensures both parties agree on roles without additional communication
                const otherUserId = message.sender_id;
                const isInitiator = this.userId < otherUserId;
                debugLog(`[ECDH] Role determination: ${isInitiator ? 'Initiator' : 'Responder'} (my ID: ${this.userId}, other ID: ${otherUserId})`);

                // Initialize Double Ratchet (PFS + PCS) with identity manager and ECDH keypairs.
                // We hand the RATCHET keypair to the ratchet, never the handshake
                // keypair that derived S - that one is destroyed below so S cannot
                // be recomputed from any state the ratchet retains.
                await window.cryptoManager.initializeDoubleRatchet(
                    this.identityManager,                  // Identity manager for signing ephemeral keys
                    sessionKeyMaterial,
                    isInitiator,
                    this.ecdhManager.ratchetKeyPair,       // Our ratchet keypair (becomes DHs)
                    this.ecdhManager.otherRatchetPublicKey // Peer's ratchet public key (becomes DHr)
                );

                // Generate the SAS over roomId, both identity keys, and both
                // handshake+ratchet public-key pairs.
                // NOTE: Must be called BEFORE destroyEphemeralKeys()
                // The code carries the peer identity key it was computed for:
                // confirming it verifies that key and no other (audit C-F1).
                this.sas = {
                    ...(await this.ecdhManager.generateSAS(this.roomId)),
                    peerIdentityRaw,
                };
                this.sasBackup = this.sas;  // Backup for reopening verification

                // Show the SAS modal only when verification is still required.
                // A verdict carries over only for the very key it was given for.
                if (identityManager.isVerifiedPeerIdentity(peerIdentityRaw)) {
                    debugLog('[SECURITY] SAS already verified for this identity key - skipping modal');
                    this.sasVerificationStatus = 'verified';
                    this.sasPendingCode = null;
                    this.sasCodeChanged = false;
                } else {
                    // Audit C-F3: a decision was still outstanding on another
                    // code, so the modal the user may be comparing from has
                    // just changed under them. Say so, in the chat and in the
                    // modal, and ask again before accepting a confirmation.
                    const previousCode = this.sasPendingCode;
                    this.sasCodeChanged = previousCode !== null && previousCode !== this.sas.hex;
                    this.sasPendingCode = this.sas.hex;
                    if (this.sasCodeChanged) {
                        this.addSystemMessage('The security code changed while you were comparing it. Compare the new code from the start before you confirm it.');
                    }
                    this.sasVerificationStatus = 'pending';  // Show verification modal
                }

                // Destroy ephemeral ECDH keys to maintain Perfect Forward Secrecy
                // After Chain Ratchet initialization, ECDH keys are no longer needed.
                // Keeping them in memory would allow session key re-derivation attacks.
                // This ensures true Perfect Forward Secrecy.

                // Zero out session key material (clear sensitive data from memory)
                sessionKeyMaterial.fill(0);

                // Clear handshake timeout (handshake completed successfully)
                this.ecdhManager.clearTimeout();

                // Delete bootstrap key (kept for reconnection support)
                this.ecdhManager.deleteBootstrapKey();
                window.cryptoManager.deleteBootstrapKey();

                // Destroy ECDH ephemeral keys (PFS requirement - prevents re-derivation)
                this.ecdhManager.destroyEphemeralKeys();

                this.ecdhHandshakeStatus = 'complete';
                this.pfsActive = true;

                debugLog('[ECDH] ✅ Handshake complete');
                debugLog('[ECDH] 🔐 Double Ratchet active (PFS + PCS)');
                debugLog('[ECDH] SAS (for verification):', this.sas);

                this.addSystemMessage('🔐 Secure connection established (Double Ratchet active - PFS + PCS)');

            } catch (error) {
                console.error('[ECDH] Failed to process public key:', error);
                await this.handleECDHAborted();
                // Reset to 'none' to allow handshake restart if room becomes ready again
                this.ecdhHandshakeStatus = 'none';
            }
        },

        // NOTE: handleDHRatchet() removed - Signal Protocol
        // DH ratchet now happens automatically in decryptMessage() when
        // receiving a message with a new DH public key in the header.
        // This is the correct Signal Protocol behavior where ratchet
        // happens on RECEIVE, not via separate messages.

        /**
         * Peer-departure teardown that PRESERVES the identity manager.
         *
         * Audit M-1: `userleft` used to call handleECDHAborted(true), which
         * destroys the identity manager and, with it, sasVerificationStatus and
         * sasReverifyRequired. Membership frames are relay-controlled and
         * carry no authentication, so a hostile relay could forge a single
         * `userleft` to erase every trace of the user's out-of-band
         * verification and let the next handshake come up as a first-time,
         * freely-skippable SAS prompt. The reconnect path
         * (restartECDHHandshake) already handled this correctly by keeping the
         * identity alive; the leave path did not.
         *
         * This mirrors that reconnect handling: stash the peer's identity bytes
         * so the next completed handshake runs hasPeerIdentityChanged(), and
         * leave the SAS verdict intact. The verdict is bound to the verified
         * key bytes (audit C-F1), so what the peer's return produces does not
         * depend on this stash for a verified peer:
         *
         *   - same identity key: SAS carries over, no re-prompt (this is the
         *     ordinary case, since identities persist in IndexedDB for 24h).
         *   - different identity key, previously verified: sasReverifyRequired
         *     is set, the composer stays locked, and skipping is refused until
         *     the user confirms the new code out of band. Strictly stronger
         *     than the old behaviour, which offered a skippable prompt.
         *   - different identity key, never verified: a warning plus a normal
         *     first-time prompt, unchanged from before.
         *
         * Genuine MITM detection (SIGNATURE_INVALID) and quarantine overflow
         * still call handleECDHAborted(true). Destroying the identity is the
         * right answer there; a peer walking out of the room is not.
         */
        async handlePeerDeparted() {
            // Capture raw bytes, not the CryptoKey: peer identities are
            // imported non-extractable, so the cached *Raw copy is the only
            // way to diff them after the fact.
            const previousPeerIdentityRaw =
                this.identityManager && this.identityManager.peerIdentityPublicKeyRaw
                    ? new Uint8Array(this.identityManager.peerIdentityPublicKeyRaw)
                    : null;

            // Soft abort: clears the ratchet, the ECDH manager and the pending
            // quarantine, re-reads the bootstrap key, and leaves the identity
            // manager (and therefore the SAS verdict) untouched.
            await this.handleECDHAborted(false);

            if (this.identityManager) {
                this.identityManager.previousPeerIdentityRaw = previousPeerIdentityRaw;
                debugLog(
                    '[ECDH] Peer departed, identity retained (SAS verified:',
                    this.identityManager.isSASVerified(),
                    ')'
                );
            }
        },

        /**
         * Handles ECDH handshake aborted
         *
         * Cleans up ECDH state but does NOT permanently set status to 'aborted'.
         * The caller should reset status to 'none' when appropriate to allow
         * handshake to restart when room becomes ready again.
         *
         * @param {boolean} hardReset - If true, destroys identity manager and SAS
         *                              verification. Use for MITM detection and
         *                              quarantine overflow. A departing peer uses
         *                              handlePeerDeparted() instead (audit M-1).
         *                              Default false preserves identity for retry.
         */
        async handleECDHAborted(hardReset) {
            if (hardReset === undefined) hardReset = false;
            console.warn('[ECDH] Handshake aborted (hardReset:', hardReset, ')');

            this.clearPendingSecureMessages();

            // Cleanup ECDH manager. Its handshake timer goes with it (audit
            // C-F1): left armed, it would fire up to 30 s later and tear down
            // whatever session had replaced this one.
            this.pfsActive = false;
            if (this.ecdhManager) {
                this.ecdhManager.clearTimeout();
                this.ecdhManager = null;
            }

            // Only a hard reset destroys the identity manager
            // Soft aborts preserve identity and SAS to allow retries after transient issues
            if (hardReset && this.identityManager) {
                this.identityManager.destroy();
                this.identityManager = null;
                this.sasVerificationStatus = 'none';
                this.sasPendingCode = null;
                this.sasCodeChanged = false;
                // The re-verify lock is tied to a specific peer identity; once
                // identity state is destroyed there is nothing left to re-verify
                // against, so clear the flag (otherwise the composer would stay
                // locked through subsequent fresh handshakes).
                this.sasReverifyRequired = false;
            }

            // Full tear-down of ratchet state + re-extract bootstrap key from URL.
            // resetToBootstrapKey is async (destroys doubleRatchet and re-reads the
            // URL fragment); if the fragment is gone, surface a clear message
            // instead of attempting a handshake without a bootstrap key.
            try {
                await window.cryptoManager.resetToBootstrapKey();
            } catch (e) {
                if (e && e.message === 'BOOTSTRAP_KEY_LOST') {
                    this.addSystemMessage('🔒 Cannot reconnect securely - please re-open the original room link.');
                    this.ecdhHandshakeStatus = 'failed';
                    if (this.wsManager) this.wsManager.disconnect();
                    return;
                }
                throw e;
            }
            this.sas = null;

            // Show warning to user
            this.addSystemMessage('⚠️ Secure connection interrupted');

            // Note: ecdhHandshakeStatus is intentionally NOT set here
            // The caller is responsible for setting it to the appropriate state:
            // - 'aborted' temporarily if needed for logic
            // - 'none' when ready to allow restart
        },

        /**
         * Handles SAS code mismatch (user clicked "Code doesn't match")
         *
         * This indicates a potential MITM attack where the SAS codes don't match
         * between the two participants. Closes the SAS verification dialog and
         * shows a security warning to the user.
         */
        handleSasMismatch() {
            console.warn('[SECURITY] SAS mismatch - treating as active MITM, aborting session');

            this.clearPendingSecureMessages();

            // Destroy ratchet and identity state so the compromised chain cannot be reused.
            // Note: cryptoManager is a module-level singleton on `window`, NOT a property
            // of this Alpine store. The previous `this.cryptoManager` reference was a
            // silent no-op - keys would persist in memory until tab close.
            if (window.cryptoManager) {
                window.cryptoManager.resetToBootstrapKey().catch(() => {});
            }
            // IdentityKeyManager exposes destroy(), not reset() - calling the wrong
            // name guarded by typeof was a silent no-op. We want the keys gone now.
            if (this.identityManager && typeof this.identityManager.destroy === 'function') {
                this.identityManager.destroy();
            }
            if (this.ecdhManager && typeof this.ecdhManager.destroyEphemeralKeys === 'function') {
                this.ecdhManager.destroyEphemeralKeys();
            }
            this.pfsActive = false;

            // Permanently lock the composer for this session
            this.sasMismatchFatal = true;
            // sasMismatchFatal subsumes the re-verify lock; clear the latter
            // so we don't carry inconsistent flags across the rest of the
            // session (sasMismatchFatal already covers the lock).
            this.sasReverifyRequired = false;
            this.sas = null;
            this.sasVerificationStatus = 'mismatch';
            this.sasPendingCode = null;
            this.sasCodeChanged = false;

            // Close WebSocket with 1008 Policy Violation; suppress auto-reconnect
            if (this.wsManager) {
                this.wsManager.disconnectWithError(1008, 'SAS mismatch - session aborted');
            }

            // Free decrypted image blobs eagerly: this session is dead.
            this.cleanupImageBlobs();

            this.addSystemMessage('🚫 Security alert: codes did not match. The session has been destroyed to prevent eavesdropping. Please open a new chat.');
        },

        /**
         * Copy SAS emoji to clipboard (CSP-compatible)
         */
        copySasEmoji() {
            if (this.sas && this.sas.emoji) {
                navigator.clipboard.writeText(this.sas.emoji);
                this.sasCopied = true;
                const self = this;
                setTimeout(function() { self.sasCopied = false; }, 2000);
            }
        },

        /**
         * Handles SAS verification success (user clicked "They match").
         *
         * Audit C-F3: the click carries the code the modal was showing
         * (`confirmedCode`, its hex form) and is accepted only for that code.
         * If the session, and with it the code, changed while the modal was
         * open, the user is told so in the modal and asked to confirm that
         * the comparison was made against the code shown now.
         *
         * @param {string} confirmedCode - hex of the code the user confirmed
         */
        async handleSasVerified(confirmedCode) {
            const shown = this.sas;
            if (!shown || typeof confirmedCode !== 'string' || confirmedCode !== shown.hex) {
                console.warn('[SECURITY] SAS confirmation ignored: it does not name the code on screen');
                if (shown) {
                    this.sasCodeChanged = true;
                    this.addSystemMessage('The security code changed before your confirmation was recorded. Compare the code shown now and confirm again.');
                }
                return;
            }
            if (this.sasCodeChanged) {
                const ok = window.confirm(
                    'The security code changed while this window was open.\n\n' +
                    'Confirm only if you compared the code shown now, from the first ' +
                    'emoji to the last:\n\n' + shown.hex + '\n\n' +
                    'Press OK to confirm it, or Cancel to compare again.'
                );
                if (!ok) {
                    debugLog('[SECURITY] SAS confirmation cancelled after a code change');
                    return;
                }
            }
            debugLog('[SECURITY] SAS code verified by user - connection is secure');

            // Record the verdict for the identity key this code was computed
            // for (audit C-F1). It carries over to a later handshake only if
            // the peer presents those same bytes again.
            if (this.identityManager) {
                if (!(shown.peerIdentityRaw instanceof Uint8Array)) {
                    console.warn('[SECURITY] SAS confirmation ignored: the code names no identity key');
                    return;
                }
                this.identityManager.markSASVerified(shown.peerIdentityRaw);
            }
            this.sasPendingCode = null;
            this.sasCodeChanged = false;

            // Clear the re-verify lock (if this verification was triggered by
            // a peer-identity-changed event after a prior verified handshake).
            const wasReverify = this.sasReverifyRequired === true;
            this.sasReverifyRequired = false;

            // Close SAS verification dialog
            this.sas = null;
            this.sasVerificationStatus = 'verified';

            // Show confirmation message
            this.addSystemMessage(
                wasReverify
                    ? '✅ New key verified - secure connection re-confirmed'
                    : '✅ Key verified - secure connection confirmed'
            );

            await this.releasePendingSecureMessages();
        },

        /**
         * Handles user skipping SAS verification (user clicked "I don't want to verify").
         *
         * SECURITY: Skipping SAS leaves the chat encrypted but unauthenticated
         * against the server operator (operator could substitute identity keys
         * during the handshake - see SECURITY.md F-1 / "SAS Verification is
         * Optional"). We require an explicit second confirmation so a stray
         * tap on the skip button doesn't silently downgrade the security model.
         */
        async handleSasSkipped() {
            // If this SAS prompt was triggered by a *change* of peer identity
            // after a previous verified handshake, skipping is disabled: the
            // user already committed to verification, allowing a silent
            // downgrade now would defeat the whole point of the lock.
            if (this.sasReverifyRequired) {
                debugLog('[SECURITY] SAS skip rejected: re-verification required after identity change');
                window.alert(
                    'Cannot skip - your contact\'s identity key changed since you ' +
                    'last verified it. Please confirm whether the new security code ' +
                    'matches (out-of-band) or declare a mismatch.'
                );
                return;
            }

            // Browser-native confirm: works under our strict CSP (no eval/inline)
            // and is keyboard-accessible. The text states the consequence in
            // plain language - short enough to read, specific enough to deter.
            const ok = window.confirm(
                'Skip identity verification?\n\n' +
                'Your messages will still be encrypted, but you will NOT detect ' +
                'a man-in-the-middle attack. The server operator (or anyone ' +
                'intercepting the connection) could read your conversation.\n\n' +
                'Only skip if you are willing to accept that risk.\n\n' +
                'Press OK to skip, or Cancel to go back and verify.'
            );
            if (!ok) {
                debugLog('[SECURITY] SAS skip cancelled by user');
                return;
            }

            debugLog('[SECURITY] SAS verification skipped by user (confirmed)');

            // Close SAS verification dialog
            this.sas = null;
            this.sasVerificationStatus = 'skipped';
            this.sasPendingCode = null;
            this.sasCodeChanged = false;

            // Show info message
            this.addSystemMessage('ℹ️ Key verification skipped - connection security not confirmed');

            await this.releasePendingSecureMessages();
        },

        /**
         * Reopens the SAS verification modal
         */
        reopenSasVerification() {
            if (this.sasBackup) {
                this.sas = this.sasBackup;
                this.sasVerificationStatus = 'pending';
                this.sasPendingCode = this.sas.hex;
                this.sasCodeChanged = false;
                debugLog('[SECURITY] Reopening SAS verification modal');
            }
        },

        // ========== EMOJI PICKER METHODS ==========

        /**
         * Toggle emoji picker visibility
         */
        toggleEmojiPicker() {
            this.emojiPickerOpen = !this.emojiPickerOpen;
        },

        /**
         * Close emoji picker
         */
        closeEmojiPicker() {
            this.emojiPickerOpen = false;
        },

        /**
         * Global Escape handler. Closes the topmost dismissible overlay:
         * emoji picker first, then fullscreen image viewer. The SAS modal is
         * intentionally NOT handled here - dismissing it must be an explicit
         * "match / don't match / skip" decision by the user.
         *
         * Needed as a named method (not an inline expression) because this
         * project uses the Alpine CSP build, which forbids arbitrary JS in
         * attribute values.
         */
        handleEscape() {
            if (this.fingerprintPanelOpen) {
                this.fingerprintPanelOpen = false;
                return;
            }
            if (this.emojiPickerOpen) {
                this.emojiPickerOpen = false;
                return;
            }
            if (this.fullscreenImage) {
                this.fullscreenImage = null;
            }
        },

        /** True while 1:1 ciphertext must remain behind the SAS decision gate. */
        isSasDecisionPending() {
            if (this.roomType !== 'onetoone' || !this.pfsActive) return false;
            if (this.sasReverifyRequired) return true;
            return this.sasVerificationStatus !== 'verified'
                && this.sasVerificationStatus !== 'skipped';
        },

        /**
         * New frames must also queue while an existing quarantine is draining,
         * otherwise a fresh WebSocket frame could overtake an older frame at
         * the Double Ratchet mutex.
         */
        shouldQuarantineSecureMessage() {
            return this.isSasDecisionPending() || this.secureMessageReleaseInProgress;
        },

        async quarantineSecureMessage(kind, message) {
            if (this.pendingSecureMessages.length >= this.maxPendingSecureMessages) {
                this.clearPendingSecureMessages();
                await this.handleECDHAborted(true);
                this.ecdhHandshakeStatus = 'failed';
                this.error = '🔒 Too many messages arrived before identity verification. The secure session was closed; please open a new chat.';
                if (this.wsManager) {
                    this.wsManager.disconnectWithError(1008, 'SAS verification queue limit exceeded');
                }
                return;
            }
            // Record the arrival time: the message-age guard must not count
            // the time the user spends comparing the code (audit C-F4).
            this.pendingSecureMessages.push({ kind, message, receivedAt: Date.now() });
        },

        /** Releases quarantined ciphertext strictly in arrival order. */
        async releasePendingSecureMessages() {
            if (this.secureMessageReleaseInProgress || this.isSasDecisionPending()) return;

            const epoch = this.secureMessageQueueEpoch;
            this.secureMessageReleaseInProgress = true;
            try {
                while (this.pendingSecureMessages.length > 0
                    && epoch === this.secureMessageQueueEpoch
                    && !this.isSasDecisionPending()) {
                    const pending = this.pendingSecureMessages.shift();
                    if (pending.kind === 'message') {
                        await this.processIncomingMessage(pending.message, pending.receivedAt);
                    } else if (pending.kind === 'image') {
                        await this.processIncomingImage(pending.message, pending.receivedAt);
                    }
                }
            } finally {
                if (epoch === this.secureMessageQueueEpoch) {
                    this.secureMessageReleaseInProgress = false;
                }
            }
        },

        /** Invalidates any active drain and forgets ciphertext from that epoch. */
        clearPendingSecureMessages() {
            this.secureMessageQueueEpoch++;
            this.pendingSecureMessages = [];
            this.secureMessageReleaseInProgress = false;
        },

        /**
         * True while the composer (text input, emoji, image, send) must be
         * disabled: WebSocket not open, not enough participants to talk to,
         * or the 1:1 ECDH+Double-Ratchet handshake has not completed yet.
         *
         * Reading this as a method (instead of duplicating the boolean
         * expression on every `:disabled` attribute) keeps the template
         * readable AND CSP-safe - Alpine CSP build only accepts method
         * calls in directive values, not arbitrary expressions.
         */
        isComposerLocked() {
            if (this.sasMismatchFatal) return true;
            if (this.mlsGroupEnded) return true;
            if (!this.connected) return true;
            if (this.participantCount < 2) return true;
            if (this.roomType === 'onetoone' && !this.pfsActive) return true;
            // Peer identity changed since the user explicitly verified SAS:
            // block sends until the new code is re-confirmed (or declared
            // mismatch, which transitions to sasMismatchFatal above).
            if (this.sasReverifyRequired) return true;
            if (this.isSasDecisionPending()) return true;
            return false;
        },

        /** Placeholder copy that mirrors the current lock reason. */
        composerPlaceholder() {
            if (this.sasMismatchFatal) return 'Session destroyed - open a new chat.';
            if (this.mlsGroupEnded) return 'Group ended - create a new room.';
            if (!this.connected) return 'Connecting...';
            if (this.participantCount < 2) return 'Waiting for someone to join this room...';
            if (this.roomType === 'onetoone' && !this.pfsActive) return 'Establishing secure connection...';
            if (this.sasReverifyRequired) return 'Re-verify the new security code to continue...';
            if (this.isSasDecisionPending()) return 'Verify the security code to continue...';
            return 'Write an encrypted message...';
        },

        /** Short tooltip shown on the send button in blocked states. */
        composerLockedLabel() {
            if (this.mlsGroupEnded) return 'Group ended';
            if (!this.connected) return 'Not connected';
            if (this.participantCount < 2) return 'Waiting for peer to join';
            if (this.roomType === 'onetoone' && !this.pfsActive) return 'Waiting for secure connection...';
            if (this.sasReverifyRequired) return 'Re-verify identity to send';
            if (this.isSasDecisionPending()) return 'Verify identity before sending';
            return 'Send message';
        },

        /**
         * The callout pointing at "Copy invite link": shown while the user is
         * alone in a connected room and has not copied or shared the invite
         * yet, which is exactly when someone would otherwise copy the URL bar.
         */
        showInviteCallout() {
            return this.connected
                && this.participantCount < 2
                && !this.inviteShared
                && !this.mlsGroupEnded;
        },

        /** The callout can also be dismissed by clicking it. */
        dismissInviteCallout() {
            this.inviteShared = true;
        },

        /** Hide the group trust notice for the rest of this page's life. */
        dismissGroupTrustNotice() {
            this.groupTrustNoticeDismissed = true;
        },

        /**
         * Select emoji category
         */
        selectEmojiCategory(category) {
            this.selectedEmojiCategory = category;
            if (window.emojiManager) {
                this.currentEmojis = window.emojiManager.getEmojiForCategory(category);
            }
        },

        /**
         * Insert emoji into message input
         */
        insertEmoji(emoji) {
            this.messageInput += emoji;
            // Focus back on input field
            this.$nextTick(() => {
                const inputField = this.$refs.messageInputField;
                if (inputField) {
                    inputField.focus();
                }
            });
        },

        /**
         * Render message text with emoji substitution and code blocks
         * @param {string} text - Raw message text
         * @returns {string} - HTML-safe rendered message
         */
        renderMessage(text) {
            if (!text) return '';
            if (window.emojiManager) {
                return window.emojiManager.renderWithCodeBlocks(text);
            }
            // Fallback: escape HTML and convert newlines
            return text
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/\n/g, '<br>');
        }
    });

    // Initialize the chat room after Alpine is ready
    Alpine.store('chatRoom').init();
});
