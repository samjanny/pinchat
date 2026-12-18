#!/usr/bin/env node

/**
 * Security Properties Test Suite
 *
 * Tests security invariants that are not part of the core protocol correctness
 * but are required by the security model:
 *
 * - Creator bootstrap key must be non-extractable (LOW-B2)
 * - Joiner bootstrap key must be non-extractable
 * - Identity private key must be non-extractable
 */

const { webcrypto } = require('crypto');
const { subtle } = webcrypto;
const assert = require('assert');
const fs = require('fs');
const path = require('path');

// Required globals for production modules under Node.
global.debugLog = () => {};
global.debugError = () => {};
global.debugWarn = () => {};

// crypto.js must be required first so it promotes the AAD globals before
// downstream modules evaluate. Loading identity.js as the real production
// module is the point of the F-02 regression test below; the pure fragment
// helpers additionally exercise canonical MLS bootstrap pin parsing.
const {
    CryptoManager,
    encodeMlsBootstrapPin,
    parseMlsBootstrapPins,
} = require('../static/js/crypto.js');
const { IdentityKeyManager } = require('../static/js/identity.js');

async function runTests() {
    console.log('='.repeat(70));
    console.log('SECURITY PROPERTIES TEST SUITE');
    console.log('='.repeat(70));
    console.log('');

    let passed = 0;
    let failed = 0;

    // -------------------------------------------------------------------------
    // Test 1: Creator bootstrap key is non-extractable
    // -------------------------------------------------------------------------
    console.log('--- Test 1: Creator Bootstrap Key Is Non-Extractable ---');
    try {
        // Mirrors crypto.js CryptoManager.generateKey() after the LOW-B2 fix:
        // extractable must be false so an XSS occurring after fragment removal
        // cannot exfiltrate the raw key bytes via exportKey().
        const algorithm = { name: 'AES-GCM', length: 256 };
        const key = await subtle.generateKey(algorithm, false /* non-extractable */, ['encrypt', 'decrypt']);

        let exportFailed = false;
        try {
            await subtle.exportKey('raw', key);
        } catch (e) {
            exportFailed = true;
            console.log(`  exportKey rejected (expected): ${e.name}`);
        }

        if (exportFailed) {
            console.log('PASSED: non-extractable creator key cannot be exported');
            passed++;
        } else {
            console.log('FAILED: key was exported - extractable=false not enforced');
            failed++;
        }
    } catch (e) {
        console.log('FAILED:', e.message);
        failed++;
    }
    console.log('');

    // -------------------------------------------------------------------------
    // Test 2: Joiner bootstrap key is non-extractable
    // -------------------------------------------------------------------------
    console.log('--- Test 2: Joiner Bootstrap Key Is Non-Extractable ---');
    try {
        // Mirrors crypto.js CryptoManager.extractKeyFromURL():
        // key imported from raw bytes with extractable=false.
        const rawBytes = webcrypto.getRandomValues(new Uint8Array(32));
        const algorithm = { name: 'AES-GCM', length: 256 };
        const key = await subtle.importKey('raw', rawBytes, algorithm, false /* non-extractable */, ['encrypt', 'decrypt']);

        let exportFailed = false;
        try {
            await subtle.exportKey('raw', key);
        } catch (e) {
            exportFailed = true;
            console.log(`  exportKey rejected (expected): ${e.name}`);
        }

        if (exportFailed) {
            console.log('PASSED: non-extractable joiner key cannot be exported');
            passed++;
        } else {
            console.log('FAILED: key was exported - extractable=false not enforced');
            failed++;
        }
    } catch (e) {
        console.log('FAILED:', e.message);
        failed++;
    }
    console.log('');

    // -------------------------------------------------------------------------
    // Test 3: Identity private key is non-extractable
    // -------------------------------------------------------------------------
    console.log('--- Test 3: Identity Private Key Is Non-Extractable ---');
    try {
        // Mirrors identity.js IdentityKeyManager.generateIdentityKey():
        // private key generated with extractable=false.
        const kp = await subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-384' },
            false, /* non-extractable */
            ['sign', 'verify']
        );

        let privateExportFailed = false;
        try {
            await subtle.exportKey('pkcs8', kp.privateKey);
        } catch (e) {
            privateExportFailed = true;
            console.log(`  Private exportKey rejected (expected): ${e.name}`);
        }

        // Public key must still be exportable (sent to peer during handshake)
        let publicExportSucceeded = false;
        try {
            await subtle.exportKey('raw', kp.publicKey);
            publicExportSucceeded = true;
            console.log('  Public exportKey succeeded (expected)');
        } catch (e) {
            console.log(`  Public exportKey failed (unexpected): ${e.message}`);
        }

        if (privateExportFailed && publicExportSucceeded) {
            console.log('PASSED: identity private key non-extractable, public key extractable');
            passed++;
        } else {
            console.log(`FAILED: privateExportFailed=${privateExportFailed}, publicExportSucceeded=${publicExportSucceeded}`);
            failed++;
        }
    } catch (e) {
        console.log('FAILED:', e.message);
        failed++;
    }
    console.log('');

    // -------------------------------------------------------------------------
    // Test 4: Extractable key CAN be exported (positive control)
    // -------------------------------------------------------------------------
    console.log('--- Test 4: Extractable Key Can Be Exported (positive control) ---');
    try {
        const algorithm = { name: 'AES-GCM', length: 256 };
        const key = await subtle.generateKey(algorithm, true /* extractable */, ['encrypt', 'decrypt']);

        let exported = false;
        try {
            const raw = await subtle.exportKey('raw', key);
            exported = raw.byteLength === 32;
            console.log(`  Exported ${raw.byteLength} bytes (expected 32)`);
        } catch (e) {
            console.log(`  exportKey failed (unexpected): ${e.message}`);
        }

        if (exported) {
            console.log('PASSED: extractable key exports correctly (32 bytes)');
            passed++;
        } else {
            console.log('FAILED: extractable key should export 32 raw bytes');
            failed++;
        }
    } catch (e) {
        console.log('FAILED:', e.message);
        failed++;
    }
    console.log('');

    // -------------------------------------------------------------------------
    // Test 5: F-02 regression - IdentityKeyManager production path
    // -------------------------------------------------------------------------
    // Test 3 above verifies the GENERIC pattern (generateKey(false, ...) yields
    // a non-extractable private key). Test 5 exercises the REAL production
    // class `IdentityKeyManager.generateIdentityKeypair()`. Before v0.2.5 the
    // class used a three-step round-trip (extractable=true -> exportKey('pkcs8')
    // -> importKey(false) -> fill(0)) that briefly placed the raw private key
    // bytes in the JS heap. F-02 collapsed it to a single non-extractable
    // generateKey. This test exists to catch any future regression that
    // re-introduces an extractable intermediate.
    console.log('--- Test 5: IdentityKeyManager produces non-extractable private (F-02) ---');
    try {
        const mgr = new IdentityKeyManager();
        const kp = await mgr.generateIdentityKeypair();

        // The class either restored a persisted keypair from IndexedDB (not
        // available under Node, so we always hit the freshly-minted branch)
        // or generated one. Either way, the private side must be unreadable.
        let privateExportFailed = false;
        try {
            await subtle.exportKey('pkcs8', kp.privateKey);
        } catch (e) {
            privateExportFailed = true;
            console.log(`  Private exportKey rejected (expected): ${e.name}`);
        }

        // Public side must still export (used by exportIdentityPublicKey + SAS).
        let publicExportSucceeded = false;
        try {
            const pub = await subtle.exportKey('raw', kp.publicKey);
            publicExportSucceeded = pub.byteLength === 97; // uncompressed P-384
            console.log(`  Public exportKey succeeded: ${pub.byteLength} bytes`);
        } catch (e) {
            console.log(`  Public exportKey failed (unexpected): ${e.message}`);
        }

        // Sign+verify roundtrip exercises the actual usages array on the keypair.
        let signVerifyOk = false;
        let failedImportWasAtomic = false;
        try {
            const data = new TextEncoder().encode('F-02 regression payload');
            const sig = await mgr.sign(data);
            await mgr.importPeerIdentityPublicKey(await subtle.exportKey('raw', kp.publicKey));
            await mgr.verify(data, sig);
            signVerifyOk = true;
            console.log('  sign+verify roundtrip OK');

            const previousKey = mgr.peerIdentityPublicKey;
            const previousRaw = new Uint8Array(mgr.peerIdentityPublicKeyRaw);
            const offCurve = new Uint8Array(97);
            offCurve[0] = 0x04;
            let rejected = false;
            try {
                await mgr.importPeerIdentityPublicKey(offCurve);
            } catch (_) {
                rejected = true;
            }
            failedImportWasAtomic = rejected
                && mgr.peerIdentityPublicKey === previousKey
                && Buffer.from(mgr.peerIdentityPublicKeyRaw).equals(Buffer.from(previousRaw));
            console.log(`  failed peer-key import left prior state unchanged: ${failedImportWasAtomic}`);
        } catch (e) {
            console.log(`  sign+verify failed (unexpected): ${e.message}`);
        }

        if (privateExportFailed && publicExportSucceeded && signVerifyOk && failedImportWasAtomic) {
            console.log('PASSED: F-02 - non-extractable identity + transactional peer import');
            passed++;
        } else {
            console.log(`FAILED: privateExportFailed=${privateExportFailed}, publicExportSucceeded=${publicExportSucceeded}, signVerifyOk=${signVerifyOk}, failedImportWasAtomic=${failedImportWasAtomic}`);
            failed++;
        }
    } catch (e) {
        console.log('FAILED:', e.message);
        failed++;
    }
    console.log('');

    // -------------------------------------------------------------------------
    // Test 6: MLS invite identity pins are paired and canonically encoded
    // -------------------------------------------------------------------------
    console.log('--- Test 6: MLS Bootstrap Pin Fragment Canonicality ---');
    try {
        const groupId = webcrypto.getRandomValues(new Uint8Array(32));
        const creatorKeyHash = webcrypto.getRandomValues(new Uint8Array(32));
        const gid = encodeMlsBootstrapPin(groupId);
        const creator = encodeMlsBootstrapPin(creatorKeyHash);
        const parsed = parseMlsBootstrapPins(
            `key=ignored&mls_gid=${gid}&mls_creator=${creator}`,
        );
        const roundTrip = Buffer.from(parsed.groupId).equals(Buffer.from(groupId))
            && Buffer.from(parsed.creatorKeyHash).equals(Buffer.from(creatorKeyHash));

        let missingPairRejected = false;
        let duplicateRejected = false;
        let nonCanonicalRejected = false;
        try {
            parseMlsBootstrapPins(`mls_gid=${gid}`);
        } catch (_) { missingPairRejected = true; }
        try {
            parseMlsBootstrapPins(
                `mls_gid=${gid}&mls_gid=${gid}&mls_creator=${creator}`,
            );
        } catch (_) { duplicateRejected = true; }
        try {
            parseMlsBootstrapPins(
                `mls_gid=${gid}%3D&mls_creator=${creator}`,
            );
        } catch (_) { nonCanonicalRejected = true; }

        // Production reconstruction path: the creator starts from a stashed
        // PSK-only fragment, installs its freshly generated pins, and later
        // copyLink() obtains the complete fragment without restoring it to the
        // URL bar.
        const savedWindow = global.window;
        const savedSessionStorage = global.sessionStorage;
        const storage = new Map([
            ['pinchat_hash:/static/chat.html?room=test', '#key=bootstrap-secret'],
        ]);
        global.window = {
            location: {
                hash: '', pathname: '/static/chat.html', search: '?room=test',
            },
        };
        global.sessionStorage = {
            getItem: (key) => storage.get(key) || null,
            setItem: (key, value) => storage.set(key, value),
        };
        const mgr = new CryptoManager();
        mgr.setMlsBootstrapPins(groupId, creatorKeyHash);
        const shareable = mgr.getInviteFragment({ requireMlsPins: true });
        const reconstructed = parseMlsBootstrapPins(shareable);
        const reconstructionOk = shareable.startsWith('#key=bootstrap-secret&')
            && Buffer.from(reconstructed.groupId).equals(Buffer.from(groupId))
            && Buffer.from(reconstructed.creatorKeyHash)
                .equals(Buffer.from(creatorKeyHash));
        global.window = savedWindow;
        global.sessionStorage = savedSessionStorage;

        if (roundTrip && missingPairRejected && duplicateRejected
            && nonCanonicalRejected && reconstructionOk) {
            console.log('PASSED: MLS pins round-trip canonically; malformed pairs rejected');
            passed++;
        } else {
            console.log('FAILED: MLS bootstrap pin parser accepted ambiguity');
            failed++;
        }
    } catch (e) {
        console.log('FAILED:', e.message);
        failed++;
    }
    console.log('');

    // -------------------------------------------------------------------------
    // Test 7: The extensions read the latest manifest, and accept this one
    // -------------------------------------------------------------------------
    console.log('--- Test 7: Extension release pins are manifest-compatible ---');
    try {
        const root = path.join(__dirname, '..');
        const signed = JSON.parse(fs.readFileSync(path.join(root, 'hashes.json.signed'), 'utf8'));
        const chromeBackground = fs.readFileSync(path.join(root, 'extensions/chrome/background.js'), 'utf8');
        const firefoxBackground = fs.readFileSync(path.join(root, 'extensions/firefox/background.js'), 'utf8');
        const chromeManifest = JSON.parse(fs.readFileSync(path.join(root, 'extensions/chrome/manifest.json'), 'utf8'));
        const firefoxManifest = JSON.parse(fs.readFileSync(path.join(root, 'extensions/firefox/manifest.json'), 'utf8'));
        const readPin = (source, name) => {
            const match = source.match(new RegExp(`const ${name} = (?:'([^']+)'|([0-9]+));`));
            if (!match) throw new Error(`${name} not found`);
            return match[1] === undefined ? Number(match[2]) : match[1];
        };
        const chromeBranch = readPin(chromeBackground, 'MANIFEST_BRANCH');
        const firefoxBranch = readPin(firefoxBackground, 'MANIFEST_BRANCH');
        const chromeFloor = readPin(chromeBackground, 'MIN_KNOWN_SEQUENCE');
        const firefoxFloor = readPin(firefoxBackground, 'MIN_KNOWN_SEQUENCE');
        const readPublicKey = (source) => {
            const match = source.match(/const PINCHAT_PUBLIC_KEY = `([\s\S]*?)`;/);
            if (!match) throw new Error('PINCHAT_PUBLIC_KEY not found');
            return match[1];
        };

        // Both builds read the manifest from main, the release the site
        // should be serving, and no longer name a release tag: a release of
        // the site needs a signature, not a release of the extension.
        const readsMain = [chromeBackground, firefoxBackground].every((source) => !/GITHUB_TAG/.test(source)
            && /HASH_LIST_URL: `https:\/\/raw\.githubusercontent\.com\/\$\{GITHUB_REPO\}\/\$\{MANIFEST_BRANCH\}\/hashes\.json\.signed`/
                .test(source));
        const pinsOk = chromeBranch === 'main'
            && firefoxBranch === chromeBranch
            && readsMain
            && Number.isSafeInteger(chromeFloor)
            && chromeFloor > 0
            && chromeFloor <= signed.data.sequence
            && firefoxFloor === chromeFloor
            && chromeManifest.version === '1.8.0'
            && firefoxManifest.version === chromeManifest.version
            && readPublicKey(chromeBackground) === readPublicKey(firefoxBackground);
        if (!pinsOk) {
            throw new Error(
                `branch chrome/firefox=${chromeBranch}/${firefoxBranch}, reads main: ${readsMain}, `
                + `floor=${chromeFloor}/${firefoxFloor}, signed=${signed.data.sequence}, `
                + `extension=${chromeManifest.version}/${firefoxManifest.version}`,
            );
        }
        console.log(`  Manifest from ${chromeBranch}, sequence floor ${chromeFloor}, extension ${chromeManifest.version}`);
        console.log('PASSED: Chrome and Firefox release pins are aligned');
        passed++;
    } catch (e) {
        console.log('FAILED:', e.message);
        failed++;
    }
    console.log('');

    // -------------------------------------------------------------------------
    // Test 7: Extension CSP is preventive, pinned, and deterministic
    // -------------------------------------------------------------------------
    console.log('--- Test 8: Extension enforces signed script hashes before execution ---');
    try {
        const root = path.join(__dirname, '..');
        const signed = JSON.parse(fs.readFileSync(path.join(root, 'hashes.json.signed'), 'utf8'));
        const chromeManifest = JSON.parse(fs.readFileSync(path.join(root, 'extensions/chrome/manifest.json'), 'utf8'));
        const firefoxManifest = JSON.parse(fs.readFileSync(path.join(root, 'extensions/firefox/manifest.json'), 'utf8'));
        const chromeRules = JSON.parse(fs.readFileSync(path.join(root, 'extensions/chrome/rules.json'), 'utf8'));
        const firefoxRules = JSON.parse(fs.readFileSync(path.join(root, 'extensions/firefox/rules.json'), 'utf8'));
        const { buildRules, PAGES, pageRegex } = require('../extensions/generate-csp-rules');

        for (const manifest of [chromeManifest, firefoxManifest]) {
            assert(manifest.permissions.includes('declarativeNetRequestWithHostAccess'));
            assert.strictEqual(manifest.declarative_net_request.rule_resources[0].enabled, true);
            assert.strictEqual(manifest.declarative_net_request.rule_resources[0].path, 'rules.json');
        }
        assert.deepStrictEqual(chromeRules, buildRules(signed, 'chrome'));
        assert.deepStrictEqual(firefoxRules, buildRules(signed, 'firefox'));
        assert(chromeRules[0].action.responseHeaders[0].value.includes("script-src 'none'"));
        const pageRules = chromeRules.filter((rule) => rule.action.type === 'modifyHeaders').slice(1);
        assert.strictEqual(pageRules.length, PAGES.length, 'one policy rule per page');
        for (const rule of pageRules) {
            const csp = rule.action.responseHeaders[0].value;
            assert(!/script-src[^;]*'self'/.test(csp), 'script-src must not trust the origin');
            assert(csp.includes("'sha256-"), 'page rule must pin at least one signed script');
        }


        // Coverage, not just freshness. The rules used to be derived from a
        // hand-maintained script list that had drifted: chat.html loaded
        // theme.js, pow.js and nicknames.js, none were pinned, and with no
        // 'self' in script-src all three were blocked for extension users.
        const sriOf = (hex) => `sha256-${Buffer.from(hex, 'hex').toString('base64')}`;
        const signedHashes = new Map(signed.data.files.map((f) => [f.path, f.hash]));
        // Rules are found by the exact filter the generator emits for each
        // page. Recovering the page from the filter by string surgery made
        // this loop skip every rule once the filter's suffix changed.
        let pagesCovered = 0;
        for (const page of PAGES) {
            const rule = chromeRules.find((candidate) => candidate.condition.regexFilter === pageRegex(page));
            assert(rule, `no policy rule for ${page}`);
            pagesCovered++;
            const html = fs.readFileSync(path.join(root, page.replace(/^\//, '')), 'utf8');
            const policy = rule.action.responseHeaders[0].value.split(';')[0];
            for (const m of html.matchAll(/<script\b[^>]*\ssrc="([^"]+)"/g)) {
                const hex = signedHashes.get(m[1]);
                assert(hex, `${page} loads ${m[1]}, absent from the signed manifest`);
                assert(
                    policy.includes(`'${sriOf(hex)}'`),
                    `${page} loads ${m[1]} but its hash is not pinned in script-src`,
                );
            }
        }
        assert.strictEqual(pagesCovered, PAGES.length);

        console.log('PASSED: packaged DNR rules replace origin trust with per-page signed hashes');
        passed++;
    } catch (e) {
        console.log('FAILED:', e.message);
        failed++;
    }
    console.log('');

    // -------------------------------------------------------------------------
    // Test 9: Offline resilience and network-quiet behaviour of the verifier
    // -------------------------------------------------------------------------
    console.log('--- Test 9: Verifier survives an unreachable manifest host ---');
    try {
        const root = path.join(__dirname, '..');
        const backgrounds = {
            chrome: fs.readFileSync(path.join(root, 'extensions/chrome/background.js'), 'utf8'),
            firefox: fs.readFileSync(path.join(root, 'extensions/firefox/background.js'), 'utf8'),
        };

        for (const [browser, source] of Object.entries(backgrounds)) {
            // A transport failure must fall back to the last manifest that
            // cleared both gates. Without this, anyone able to drop the
            // connection to the manifest host switches the detection layer
            // off, which is the cheapest possible attack on a verifier.
            assert(
                /const MANIFEST_CACHE_KEY = /.test(source),
                `${browser}: manifest cache key missing`,
            );
            assert(
                /async function loadCachedManifest\(/.test(source),
                `${browser}: loadCachedManifest missing`,
            );
            assert(
                /async function cacheSignedManifest\(/.test(source),
                `${browser}: cacheSignedManifest missing`,
            );

            // The cached copy is re-validated on read, so tampering with
            // extension storage buys nothing a forged signature would not.
            const loadBody = source.slice(source.indexOf('async function loadCachedManifest('));
            assert(
                loadBody.slice(0, 2000).includes('validateSignedManifest'),
                `${browser}: cached manifest is not re-validated on read`,
            );

            // A bad signature or a downgrade must never be rescued by the
            // cache: those are attack signals, not transport problems. The
            // rejection branch has to return before any cache lookup.
            const rejectStart = source.indexOf('if (!result.ok) {');
            assert(rejectStart > 0, `${browser}: no rejection branch after validation`);
            const rejectEnd = source.indexOf('return verificationState;', rejectStart);
            assert(rejectEnd > rejectStart, `${browser}: rejection branch does not return`);
            const rejectBranch = source.slice(rejectStart, rejectEnd);
            assert(
                rejectBranch.includes("verificationState.signatureStatus ="),
                `${browser}: rejection branch does not record the failure`,
            );
            assert(
                !rejectBranch.includes('loadCachedManifest'),
                `${browser}: rejected manifest falls back to the cache`,
            );

            // Background-driven verification must be gated so an idle
            // browser stops beaconing the manifest host every few minutes.
            assert(
                /async function verifyIfRelevant\(/.test(source),
                `${browser}: verifyIfRelevant missing`,
            );
            assert(
                /onAlarm\.addListener[\s\S]{0,200}?verifyIfRelevant\(/.test(source),
                `${browser}: alarm still fetches unconditionally`,
            );
            assert(
                !/^verifyIntegrity\(\);$/m.test(source),
                `${browser}: background start still fetches unconditionally`,
            );

            // The content script pulls the manifest on load; the 'popup'
            // profile rejects any sender carrying sender.tab, so GET_STATUS
            // has to use the shared read-only profile.
            assert(
                /message\.type === 'GET_STATUS'\)\s*\{\s*if \(!isSenderTrusted\(sender, 'status'\)\)/.test(source),
                `${browser}: GET_STATUS does not accept the content script`,
            );
            assert(
                /if \(profile === 'status'\)/.test(source),
                `${browser}: 'status' sender profile missing`,
            );
        }

        console.log('  Cached-manifest fallback, fail-closed rejection, gated background fetch');
        console.log('PASSED: verifier degrades safely and stays quiet when idle');
        passed++;
    } catch (e) {
        console.log('FAILED:', e.message);
        failed++;
    }
    console.log('');

    // -------------------------------------------------------------------------
    // Test 10: audit C-F2 - one identity key per room
    // -------------------------------------------------------------------------
    // Every 1:1 header signature is computed over cleartext fields, so the
    // relay can recover the signer's identity public key from two headers.
    // With one stored identity shared by all rooms it could link every room
    // a browser opened; with one per room it learns nothing it cannot
    // already see inside that room.
    console.log('--- Test 10: Identity keys are stored per room, never shared (C-F2) ---');
    {
        const { createFakeIndexedDB } = require('./helpers/fake-indexeddb');
        const savedIndexedDB = global.indexedDB;
        try {
            const fakeDb = createFakeIndexedDB();
            global.indexedDB = fakeDb;
            const raw = async (kp) => Buffer.from(await subtle.exportKey('raw', kp.publicKey)).toString('hex');
            const fresh = () => new IdentityKeyManager();

            // An identity written by an earlier release under the single
            // cross-room entry: it must be neither reused nor kept.
            const legacy = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
            await fresh().generateIdentityKeypair('seed-room');
            const store = fakeDb.store('pinchat_identity_v1', 'keys');
            const now = Date.now();
            store.set('identity', {
                version: 1, privateKey: legacy.privateKey, publicKey: legacy.publicKey,
                createdAt: now, expiresAt: now + 60 * 60 * 1000,
            });
            store.set('room:expired', {
                version: 1, privateKey: legacy.privateKey, publicKey: legacy.publicKey,
                createdAt: now - 2000, expiresAt: now - 1000,
            });

            const roomA = '0a0a0a0a-0000-4000-8000-00000000000a';
            const roomB = '0b0b0b0b-0000-4000-8000-00000000000b';
            // Unexpired per-room entries written by v0.9.4 and earlier hold
            // P-256 keypairs under schema version 1: one for room A itself,
            // one for a room that is not reopened.
            const entryKeyA = 'room:' + require('crypto')
                .createHash('sha256').update(roomA).digest('hex');
            for (const key of [entryKeyA, 'room:other-p256']) {
                store.set(key, {
                    version: 1, privateKey: legacy.privateKey, publicKey: legacy.publicKey,
                    createdAt: now, expiresAt: now + 60 * 60 * 1000,
                });
            }
            const a1 = await raw(await fresh().generateIdentityKeypair(roomA));
            const a2 = await raw(await fresh().generateIdentityKeypair(roomA));
            const b1 = await raw(await fresh().generateIdentityKeypair(roomB));
            const legacyRaw = await raw(legacy);
            const ephemeralBefore = store.size;
            const unscoped = await raw(await fresh().generateIdentityKeypair());

            assert.strictEqual(a1, a2, 'reopening the same room restores its identity (C-04)');
            assert.notStrictEqual(a1, b1, 'two rooms must not share an identity key');
            assert.notStrictEqual(a1, legacyRaw, 'the legacy cross-room identity must not be reused');
            assert(!store.has('identity'), 'the legacy cross-room entry is deleted');
            assert(!store.has('room:expired'), 'expired entries are swept');
            assert.strictEqual(a1.length, 2 * 97, 'the room identity is a 97-byte P-384 point');
            assert(!store.has('room:other-p256'), 'unexpired P-256 entries of schema version 1 are swept');
            assert.strictEqual(store.get(entryKeyA).version, 2, 'the P-256 entry of the reopened room is replaced');
            assert(![...store.keys()].some((k) => k.includes(roomA) || k.includes(roomB)),
                'room IDs are not stored in clear as entry keys');
            assert.strictEqual(store.size, ephemeralBefore, 'an identity without a room is not persisted');
            assert.notStrictEqual(unscoped, a1);
            console.log('PASSED: per-room identity, legacy shared entry removed, expired entries swept');
            passed++;
        } catch (e) {
            console.log('FAILED:', e.message);
            failed++;
        } finally {
            global.indexedDB = savedIndexedDB;
        }
    }
    console.log('');

    // -------------------------------------------------------------------------
    // Test 11: audit C-F5 - the bootstrap-key stash is bound to its room
    // -------------------------------------------------------------------------
    // Every room is served at /static/chat.html, the room ID travels in
    // ?room=. A stash keyed by pathname alone let a keyless link to room B,
    // opened in the tab that had room A, silently adopt room A's key, and
    // "Copy invite link" then produced ?room=B#key=<room A's key>.
    console.log('--- Test 11: Bootstrap-key stash is bound to the room (C-F5) ---');
    {
        const savedWindow = global.window;
        const savedSessionStorage = global.sessionStorage;
        const savedHistory = global.history;
        try {
            const roomA = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
            const roomB = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
            const keyA = Buffer.alloc(32, 17).toString('base64url');
            const keyB = Buffer.alloc(32, 34).toString('base64url');
            const storage = new Map();
            global.sessionStorage = {
                getItem: (k) => (storage.has(k) ? storage.get(k) : null),
                setItem: (k, v) => storage.set(k, String(v)),
                removeItem: (k) => storage.delete(k),
            };
            const location = { pathname: '/static/chat.html', search: '', hash: '' };
            global.window = { location };
            global.history = { replaceState() { location.hash = ''; } };
            const open = async (roomId, hash) => {
                location.search = `?room=${roomId}`;
                location.hash = hash;
                const mgr = new CryptoManager();   // a page load
                return { mgr, key: await mgr.extractKeyFromURL() };
            };

            // Room A through its invite link; the URL is scrubbed into the stash.
            const a = await open(roomA, `#key=${keyA}`);
            assert(a.key, 'the invite link loads');
            assert.strictEqual(location.hash, '', 'the fragment leaves the URL bar');

            // Same tab, keyless link to room B (with a pre-fix unbound stash
            // of room A's key lying around as well).
            storage.set('pinchat_hash:/static/chat.html', `#key=${keyA}`);
            const b = await open(roomB, '');
            assert.strictEqual(b.key, null, 'a keyless link to another room gets no key');
            assert.strictEqual(b.mgr.getInviteFragment({ requireMlsPins: false }), null,
                '"Copy invite link" in room B cannot hand out room A\'s key');
            assert(!storage.has('pinchat_hash:/static/chat.html'), 'the unbound legacy stash is dropped');

            // A reload of room A still restores its own key from the stash.
            const again = await open(roomA, '');
            assert(again.key, 'reloading the same room restores its key');
            assert.strictEqual(again.mgr.getInviteFragment({ requireMlsPins: false }), `#key=${keyA}`);

            // The login bounce stashes for the room the invite link names.
            const loginSource = fs.readFileSync(path.join(__dirname, '../static/js/login-stash.js'), 'utf8');
            const loginLocation = {
                hash: `#key=${keyB}`, search: `?redirect=/c/${roomB}`, pathname: '/static/login.html',
            };
            const vm = require('vm');
            vm.runInNewContext(loginSource, {
                window: { location: loginLocation },
                URLSearchParams, sessionStorage: global.sessionStorage,
                history: { replaceState() {} }, setTimeout() {},
            });
            const afterLogin = await open(roomB, '');
            assert(afterLogin.key, 'the login stash is found by the room it was made for');
            assert.strictEqual(afterLogin.mgr.getInviteFragment({ requireMlsPins: false }), `#key=${keyB}`);
            const other = await open(roomA, '');
            assert.strictEqual(other.mgr.getInviteFragment({ requireMlsPins: false }), `#key=${keyA}`,
                'and by no other room');
            console.log('PASSED: the stash is keyed by room; no room can use or leak another room\'s key');
            passed++;
        } catch (e) {
            console.log('FAILED:', e.message);
            failed++;
        } finally {
            global.window = savedWindow;
            global.sessionStorage = savedSessionStorage;
            global.history = savedHistory;
        }
    }
    console.log('');

    // -------------------------------------------------------------------------
    // Test 12: The CI SRI gate reads every script and stylesheet tag
    // -------------------------------------------------------------------------
    console.log('--- Test 12: SRI gate covers every tag, whatever its attribute order ---');
    try {
        const root = path.join(__dirname, '..');
        const { sriReferences } = require('../.github/scripts/verify-sri.js');
        const references = sriReferences([
            '<script integrity="sha256-AAA=" src="/static/js/first.js"></script>',
            '<script src="/static/js/second.js" defer integrity="sha256-BBB="></script>',
            "<script src='/static/js/third.js'></script>",
            '<link href="/static/css/a.css" crossorigin="anonymous" rel="stylesheet" integrity="sha256-CCC=">',
            '<link rel="Stylesheet preload" href="/static/css/b.css">',
            '<link rel="icon" href="/static/icon.png">',
            '<script>document.title = "inline, not a reference"</script>',
        ].join('\n'));
        assert.deepStrictEqual(references.map((entry) => [entry.kind, entry.url, entry.integrity]), [
            ['script', '/static/js/first.js', 'sha256-AAA='],
            ['script', '/static/js/second.js', 'sha256-BBB='],
            ['script', '/static/js/third.js', null],
            ['link', '/static/css/a.css', 'sha256-CCC='],
            ['link', '/static/css/b.css', null],
        ]);

        // Every page of the release: each script and stylesheet tag is a
        // reference, and each one carries an integrity attribute.
        for (const page of ['index', 'login', 'chat', 'terms', 'privacy']) {
            const html = fs.readFileSync(path.join(root, 'static', `${page}.html`), 'utf8');
            const tags = (html.match(/<script\b[^>]*\ssrc=/g) || []).length
                + (html.match(/<link\b[^>]*rel="stylesheet"/g) || []).length;
            const found = sriReferences(html);
            assert.strictEqual(found.length, tags, `${page}.html: every tag is read`);
            assert(found.every((entry) => entry.integrity !== null), `${page}.html: a tag without integrity`);
        }

        // The workflow runs the gate for a pull request on the same paths
        // as for a push.
        const workflow = fs.readFileSync(path.join(root, '.github/workflows/sri-check.yml'), 'utf8');
        const pathsOf = (trigger) => {
            const block = workflow.split(new RegExp(`\\n  ${trigger}:\\n`))[1].split(/\n  [a-z_]+:\n|\njobs:/)[0];
            return [...block.matchAll(/^\s+- '([^']+)'$/gm)].map((match) => match[1]).sort();
        };
        assert.deepStrictEqual(pathsOf('pull_request'), pathsOf('push'));
        assert(pathsOf('pull_request').includes('.github/workflows/sri-check.yml'));

        console.log('PASSED: the SRI gate reads tags by attribute name and runs for every change it reads');
        passed++;
    } catch (e) {
        console.log('FAILED:', e.message);
        failed++;
    }
    console.log('');

    // =========================================================================
    // Summary
    // =========================================================================
    console.log('='.repeat(70));
    console.log(`TEST SUMMARY: ${passed} passed, ${failed} failed`);
    console.log('='.repeat(70));

    if (failed === 0) {
        console.log('ALL TESTS PASSED');
        process.exit(0);
    } else {
        console.log('SOME TESTS FAILED');
        process.exit(1);
    }
}

runTests().catch(err => {
    console.error('Test runner error:', err);
    process.exit(1);
});
