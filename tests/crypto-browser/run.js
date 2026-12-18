#!/usr/bin/env node
/**
 * Does the client cryptography work in the browsers themselves?
 *
 * The Node suite runs the client modules on Node's WebCrypto. A browser has
 * its own implementation, and three things the client relies on are not the
 * same code there:
 *
 *   - importing a P-384 private key from a PKCS#8 structure that carries no
 *     public key, which is how HPKE DeriveKeyPair hands a derived scalar to
 *     WebCrypto (static/js/mls/hpke.js);
 *   - keeping a non-extractable P-384 signing key in IndexedDB and getting a
 *     usable key back (static/js/identity.js);
 *   - P-384 ECDH, ECDSA with SHA-384, HMAC-SHA384 and AES-256-GCM as such.
 *
 * This test serves static/ from the working tree on localhost, opens a page
 * that loads the scripts of chat.html, with their integrity attributes, and
 * runs in each browser:
 *
 *   1. a 1:1 session: per-room identities stored and reloaded, the handshake,
 *      the SAS, messages in both directions across DH ratchet steps, and the
 *      sizes the relay bounds;
 *   2. MLS: DeriveKeyPair against values computed by Node (which the IETF
 *      vectors pin), then a group of three with an invite PSK: Add, Welcome,
 *      Update, and messages from every member.
 *
 * No relay runs here and nothing is sent anywhere but localhost.
 *
 * Not part of CI: it needs the browsers.
 *
 * Usage:
 *   node tests/crypto-browser/run.js [chromium] [firefox]     default: both
 *     CHROMIUM_BIN, FIREFOX_BIN   name another binary
 *
 * Exit status is the number of failed checks, or 1 when a browser did not
 * report.
 */

'use strict';

const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const repoRoot = path.join(__dirname, '..', '..');
const staticDir = path.join(repoRoot, 'static');
const wanted = process.argv.slice(2).length ? process.argv.slice(2) : ['chromium', 'firefox'];
const REPORT_TIMEOUT_MS = 180000;

// The scripts of the chat page that hold the cryptography: everything from
// debug.js to mls-session.js, in page order, with the integrity attribute the
// page gives each of them.
function cryptoScriptTags() {
    const html = fs.readFileSync(path.join(staticDir, 'chat.html'), 'utf8');
    const tags = html.match(/<script src="[^"]+"[^>]*><\/script>/g) || [];
    const first = tags.findIndex((tag) => tag.includes('/static/js/debug.js'));
    const last = tags.findIndex((tag) => tag.includes('/static/js/mls-session.js'));
    if (first === -1 || last === -1 || last < first) {
        throw new Error('chat.html no longer lists debug.js .. mls-session.js in that order');
    }
    return tags.slice(first, last + 1);
}

// DeriveKeyPair is deterministic. Node's result for these inputs is what a
// browser has to reproduce.
async function expectedDerivedKeys() {
    const HPKE = require(path.join(staticDir, 'js', 'mls', 'hpke.js'));
    const out = [];
    for (const label of ['pinchat-browser-dkp-1', 'pinchat-browser-dkp-2', 'pinchat-browser-dkp-3']) {
        const ikm = new TextEncoder().encode(label);
        const keyPair = await HPKE.deriveKeyPair(ikm);
        out.push({ label, publicKey: Buffer.from(keyPair.publicKeyBytes).toString('hex') });
    }
    return out;
}

// Runs in the page. Reports a list of { name, ok, detail }.
function scenarioSource() {
    return `(${async function scenario(expectedDerived) {
        const results = [];
        const check = (ok, name, detail) => {
            results.push({ name, ok: Boolean(ok), detail: ok ? '' : String(detail || '') });
        };
        const step = async (name, fn) => {
            try {
                await fn();
            } catch (err) {
                check(false, `${name}: completes`, (err && (err.stack || err.message)) || err);
            }
        };
        const hex = (bytes) => Array.from(new Uint8Array(bytes))
            .map((b) => b.toString(16).padStart(2, '0')).join('');
        const text = (bytes) => new TextDecoder().decode(bytes);

        // ---- 1:1 --------------------------------------------------------
        await step('1:1', async () => {
            const ROOM = '00000000-0000-0000-0000-000000000001';
            const ALICE = '11111111-1111-1111-1111-111111111111';
            const BOB = '22222222-2222-2222-2222-222222222222';
            const suffix = hex(crypto.getRandomValues(new Uint8Array(6)));
            const aliceRoom = `crypto-browser-alice-${suffix}`;
            const bobRoom = `crypto-browser-bob-${suffix}`;

            const aliceId = new IdentityKeyManager();
            const bobId = new IdentityKeyManager();
            const aliceKeys = await aliceId.generateIdentityKeypair(aliceRoom);
            await bobId.generateIdentityKeypair(bobRoom);
            const alicePub = new Uint8Array(await aliceId.exportIdentityPublicKey());
            check(alicePub.length === 97 && alicePub[0] === 0x04,
                '1:1: identity key is a 97-byte P-384 point', alicePub.length);
            check(aliceKeys.privateKey.extractable === false
                && aliceKeys.privateKey.algorithm.namedCurve === 'P-384',
            '1:1: identity private key is non-extractable P-384');

            // The stored identity comes back from IndexedDB and still signs.
            const reloaded = new IdentityKeyManager();
            await reloaded.generateIdentityKeypair(aliceRoom);
            check(hex(await reloaded.exportIdentityPublicKey()) === hex(alicePub),
                '1:1: the identity stored in IndexedDB is restored for its room');
            const probe = new TextEncoder().encode('stored identity signs');
            const probeSig = await reloaded.sign(probe);
            const verifier = new IdentityKeyManager();
            await verifier.importPeerIdentityPublicKey(alicePub);
            await verifier.verify(probe, probeSig);
            check(probeSig.byteLength === 96,
                '1:1: the restored key signs, and the signature is 96 bytes', probeSig.byteLength);

            const bootstrapKey = await crypto.subtle.generateKey(
                { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
            );
            const aliceEcdh = new window.ECDHKeyExchange(bootstrapKey, aliceId);
            const bobEcdh = new window.ECDHKeyExchange(bootstrapKey, bobId);
            await aliceEcdh.generateKeypair();
            await bobEcdh.generateKeypair();
            const aliceMsg = await aliceEcdh.encryptPublicKey(ROOM, ALICE);
            const bobMsg = await bobEcdh.encryptPublicKey(ROOM, BOB);
            check(aliceMsg.version === 3, '1:1: handshake envelope is version 3', aliceMsg.version);
            check(JSON.stringify(aliceMsg).length < 8192,
                '1:1: handshake payload is under the relay limit', JSON.stringify(aliceMsg).length);
            await aliceEcdh.decryptPublicKey(
                bobMsg.encryptedEnvelope, ROOM, BOB, bobMsg.timestamp, bobMsg.nonce, bobMsg.version,
            );
            await bobEcdh.decryptPublicKey(
                aliceMsg.encryptedEnvelope, ROOM, ALICE, aliceMsg.timestamp, aliceMsg.nonce, aliceMsg.version,
            );
            const aliceS = await aliceEcdh.deriveSessionKey();
            const bobS = await bobEcdh.deriveSessionKey();
            check(aliceS.length === 48 && hex(aliceS) === hex(bobS),
                '1:1: both sides derive the same 48-byte shared secret', aliceS.length);

            const aliceDR = new DoubleRatchet(aliceId);
            const bobDR = new DoubleRatchet(bobId);
            await aliceDR.initialize(aliceS, true, aliceEcdh.ratchetKeyPair, aliceEcdh.otherRatchetPublicKey);
            await bobDR.initialize(bobS, false, bobEcdh.ratchetKeyPair, null);
            const aliceSAS = await aliceEcdh.generateSAS(ROOM);
            const bobSAS = await bobEcdh.generateSAS(ROOM);
            check(aliceSAS.version === 5 && aliceSAS.hex === bobSAS.hex && aliceSAS.hex.length > 0,
                '1:1: SAS v5 is the same on both sides', `${aliceSAS.hex} / ${bobSAS.hex}`);

            let maxDh = 0;
            let maxSig = 0;
            const send = async (from, to, fromId, body) => {
                const packet = await from.encryptMessage(body, ROOM, fromId);
                maxDh = Math.max(maxDh, packet.header.dh.length);
                maxSig = Math.max(maxSig, packet.header.sig.length);
                const got = await to.decryptMessage(packet.payload, packet.header, ROOM, fromId);
                return got.text;
            };
            const exchanged = [
                await send(aliceDR, bobDR, ALICE, 'alice-1'),
                await send(bobDR, aliceDR, BOB, 'bob-1'),
                await send(aliceDR, bobDR, ALICE, 'alice-2'),
                await send(aliceDR, bobDR, ALICE, 'alice-3'),
                await send(bobDR, aliceDR, BOB, 'bob-2'),
                await send(aliceDR, bobDR, ALICE, 'alice-4'),
            ];
            check(exchanged.join(',') === 'alice-1,bob-1,alice-2,alice-3,bob-2,alice-4',
                '1:1: messages decrypt in both directions across DH ratchet steps', exchanged.join(','));
            check(maxDh === 130 && maxSig === 128,
                '1:1: header dh is 130 characters and sig 128 (relay caps: 140)', `${maxDh}/${maxSig}`);
            await reloaded.clearStoredIdentity();
            await bobId.clearStoredIdentity();
        });

        // ---- MLS --------------------------------------------------------
        const { HPKE, Signature, Labeled, Nodes, KeyPackage } = self.MLS;
        const Group = self.MLS.Group;

        await step('MLS DeriveKeyPair', async () => {
            for (const { label, publicKey } of expectedDerived) {
                const keyPair = await HPKE.deriveKeyPair(new TextEncoder().encode(label));
                check(hex(keyPair.publicKeyBytes) === publicKey,
                    `MLS: DeriveKeyPair("${label}") gives the public key Node gives`,
                    hex(keyPair.publicKeyBytes));
                check(keyPair.privateKey.extractable === false,
                    `MLS: derived private key "${label}" is non-extractable`);
                const sealed = await HPKE.seal(
                    keyPair.publicKeyBytes, new Uint8Array([1]), new Uint8Array([2]),
                    new TextEncoder().encode('to a derived key'),
                );
                const opened = await HPKE.open(
                    sealed.enc, keyPair.privateKey, keyPair.publicKeyBytes,
                    new Uint8Array([1]), new Uint8Array([2]), sealed.ct,
                );
                check(text(opened) === 'to a derived key',
                    `MLS: HPKE seals to and opens with the derived key "${label}"`);
            }
        });

        await step('MLS group', async () => {
            const freshIdentity = async () => {
                const kp = await Signature.generateKeyPair();
                return {
                    signaturePrivateKey: kp.privateKey,
                    signaturePublicKeyBytes: kp.publicKeyBytes,
                };
            };
            const buildKeyPackage = async () => {
                const identity = await freshIdentity();
                const initKp = await HPKE.generateKeyPair();
                const leafEncKp = await HPKE.generateKeyPair();
                const leaf = Group.buildSelfLeaf({
                    encryptionKeyBytes: leafEncKp.publicKeyBytes,
                    signatureKeyBytes: identity.signaturePublicKeyBytes,
                    credentialIdentity: identity.signaturePublicKeyBytes,
                    leafNodeSource: Nodes.LeafNodeSource.KEY_PACKAGE,
                });
                leaf.signature = await Group.signLeafNodeForKeyPackage(
                    identity.signaturePrivateKey, leaf,
                );
                const kp = {
                    version: 0x0001,
                    cipherSuite: Group.CIPHERSUITE,
                    initKey: initKp.publicKeyBytes,
                    leafNode: leaf,
                    extensions: [],
                    signature: new Uint8Array(0),
                };
                kp.signature = await Labeled.signWithLabel(
                    identity.signaturePrivateKey, 'KeyPackageTBS', KeyPackage.keyPackageTbsBytes(kp),
                );
                return { identity, initKp, leafEncKp, keyPackageBytes: KeyPackage.keyPackageBytes(kp) };
            };
            const joinArguments = async (creator, joiner, welcomeMessage, pskSecret) => ({
                welcomeMessage,
                keyPackageBytes: joiner.keyPackageBytes,
                initPrivateKey: joiner.initKp.privateKey,
                identity: joiner.identity,
                leafEncKeyPair: joiner.leafEncKp,
                ratchetTreeBytes: Nodes.ratchetTreeBytes(creator.ratchetTree),
                expectedSignerLeafIndex: 0,
                expectedCommitEpoch: creator.epoch - 1n,
                expectedGroupId: Uint8Array.from(creator.groupId),
                expectedCreatorKeyHash: await Labeled.sha256(creator.ratchetTree[0].leaf.signatureKey),
                pskSecret,
            });
            const sameEpoch = (...members) => members.every((m) =>
                m.epoch === members[0].epoch
                && hex(m.epochSecrets.epochAuthenticator) === hex(members[0].epochSecrets.epochAuthenticator));

            check(Group.CIPHERSUITE === 0x0007, 'MLS: the ciphersuite is 0x0007', Group.CIPHERSUITE);
            const psk = crypto.getRandomValues(new Uint8Array(32));
            const alice = await Group.Group.create({ identity: await freshIdentity(), pskSecret: psk });

            const bobKp = await buildKeyPackage();
            const ref = await KeyPackage.keyPackageRef(bobKp.keyPackageBytes);
            check(ref.length === 48, 'MLS: KeyPackageRef is 48 bytes (SHA-384)', ref.length);
            const addBob = await alice.commitAddMember({ keyPackageBytes: bobKp.keyPackageBytes });
            const bob = await Group.Group.joinFromWelcomeWithTree(
                await joinArguments(alice, bobKp, addBob.welcomeMessage, psk),
            );
            check(bob.nLeaves === 2 && sameEpoch(alice, bob),
                'MLS: the second member joins from the Welcome into the same epoch');

            let wrongPskRefused = false;
            try {
                await Group.Group.joinFromWelcomeWithTree(await joinArguments(
                    alice, bobKp, addBob.welcomeMessage, crypto.getRandomValues(new Uint8Array(32)),
                ));
            } catch (_err) {
                wrongPskRefused = true;
            }
            check(wrongPskRefused, 'MLS: a Welcome does not open with another invite PSK');

            const update = await alice.commitUpdate();
            await bob.processCommit(update.commitMessage);
            check(sameEpoch(alice, bob), 'MLS: an Update commit (TreeKEM path) converges');

            const carolKp = await buildKeyPackage();
            const addCarol = await alice.commitAddMember({ keyPackageBytes: carolKp.keyPackageBytes });
            await bob.processCommit(addCarol.commitMessage);
            const carol = await Group.Group.joinFromWelcomeWithTree(
                await joinArguments(alice, carolKp, addCarol.welcomeMessage, psk),
            );
            // Ratchet trees are full: three members sit in a tree of four leaves.
            check(carol.myLeafIndex === 2 && carol.nLeaves === 4 && sameEpoch(alice, bob, carol),
                'MLS: the third member joins and all three share the epoch',
                `leaf ${carol.myLeafIndex} of ${carol.nLeaves}`);

            const members = { alice, bob, carol };
            let delivered = 0;
            for (const [name, sender] of Object.entries(members)) {
                const wire = await sender.encryptApplicationMessage(`from ${name}`);
                for (const [other, receiver] of Object.entries(members)) {
                    if (other === name) continue;
                    const got = await receiver.decryptApplicationMessage(wire);
                    if (text(got.plaintext) === `from ${name}`) delivered += 1;
                }
            }
            check(delivered === 6, 'MLS: every member reads a message from every other member', delivered);

            const secondUpdate = await alice.commitUpdate();
            await bob.processCommit(secondUpdate.commitMessage);
            await carol.processCommit(secondUpdate.commitMessage);
            check(sameEpoch(alice, bob, carol),
                'MLS: an Update in a group of three reaches both other members');
            const afterUpdate = await carol.encryptApplicationMessage('after the update');
            check(text((await alice.decryptApplicationMessage(afterUpdate)).plaintext) === 'after the update',
                'MLS: messages still decrypt after the Update');
        });

        return results;
    }.toString()})`;
}

function pageHtml(tags, expectedDerived) {
    return `<!doctype html>
<html><head><meta charset="utf-8"><title>crypto-browser</title></head>
<body>
${tags.join('\n')}
<script>
(async () => {
    let results;
    try {
        results = await ${scenarioSource()}(${JSON.stringify(expectedDerived)});
    } catch (err) {
        results = [{ name: 'scenario starts', ok: false, detail: String((err && (err.stack || err.message)) || err) }];
    }
    await fetch('/report', {
        method: 'POST',
        body: JSON.stringify({ userAgent: navigator.userAgent, results }),
    });
})();
</script>
</body></html>`;
}

const CONTENT_TYPES = {
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.html': 'text/html; charset=utf-8',
    '.json': 'application/json',
};

function startServer(page, onReport) {
    const server = http.createServer((req, res) => {
        if (req.method === 'POST' && req.url === '/report') {
            let body = '';
            req.on('data', (chunk) => { body += chunk; });
            req.on('end', () => {
                res.end('ok');
                try {
                    onReport(JSON.parse(body));
                } catch (_err) {
                    onReport({ userAgent: 'unreadable report', results: [] });
                }
            });
            return;
        }
        const url = new URL(req.url, 'http://localhost');
        if (url.pathname === '/') {
            res.setHeader('content-type', CONTENT_TYPES['.html']);
            res.end(page);
            return;
        }
        if (!url.pathname.startsWith('/static/')) {
            res.statusCode = 404;
            res.end();
            return;
        }
        const file = path.normalize(path.join(staticDir, url.pathname.slice('/static/'.length)));
        if (!file.startsWith(staticDir + path.sep) || !fs.existsSync(file)) {
            res.statusCode = 404;
            res.end();
            return;
        }
        res.setHeader('content-type', CONTENT_TYPES[path.extname(file)] || 'application/octet-stream');
        // The page asks for the scripts with crossorigin="anonymous".
        res.setHeader('access-control-allow-origin', '*');
        res.end(fs.readFileSync(file));
    });
    return new Promise((resolve) => {
        server.listen(0, '127.0.0.1', () => resolve(server));
    });
}

function firstExisting(candidates) {
    const dirs = (process.env.PATH || '').split(path.delimiter);
    for (const name of candidates) {
        if (!name) continue;
        if (name.includes(path.sep)) {
            if (fs.existsSync(name)) return name;
            continue;
        }
        for (const dir of dirs) {
            const full = path.join(dir, name);
            if (fs.existsSync(full)) return full;
        }
    }
    return null;
}

const BROWSERS = {
    chromium: {
        binary: () => firstExisting([process.env.CHROMIUM_BIN, 'chromium', 'chromium-browser', 'google-chrome']),
        args: (profile, url) => ['--headless=new', '--no-sandbox', '--disable-gpu', `--user-data-dir=${profile}`, url],
        matches: (userAgent) => /Chrome\//.test(userAgent),
    },
    firefox: {
        binary: () => firstExisting([process.env.FIREFOX_BIN, 'firefox', 'firefox-esr']),
        args: (profile, url) => ['--headless', '--no-remote', '--profile', profile, url],
        matches: (userAgent) => /Firefox\//.test(userAgent),
    },
};

async function main() {
    for (const name of wanted) {
        if (!BROWSERS[name]) throw new Error(`unknown browser: ${name}`);
    }
    const page = pageHtml(cryptoScriptTags(), await expectedDerivedKeys());
    const reports = new Map();
    let notify = () => {};
    const server = await startServer(page, (report) => {
        const name = wanted.find((candidate) => BROWSERS[candidate].matches(report.userAgent));
        if (name && !reports.has(name)) reports.set(name, report);
        notify();
    });
    const url = `http://127.0.0.1:${server.address().port}/`;

    const children = [];
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pinchat-crypto-browser-'));
    let failures = 0;
    try {
        for (const name of wanted) {
            const binary = BROWSERS[name].binary();
            if (!binary) {
                console.log(`${name}: no binary found`);
                failures += 1;
                continue;
            }
            const profile = path.join(workDir, name);
            fs.mkdirSync(profile);
            children.push(spawn(binary, BROWSERS[name].args(profile, url), { stdio: 'ignore' }));
        }
        const launched = wanted.filter((name) => BROWSERS[name].binary());
        await new Promise((resolve) => {
            const timer = setTimeout(resolve, REPORT_TIMEOUT_MS);
            notify = () => {
                if (launched.every((name) => reports.has(name))) {
                    clearTimeout(timer);
                    resolve();
                }
            };
            notify();
        });

        for (const name of launched) {
            const report = reports.get(name);
            if (!report) {
                console.log(`\n${name}: no report within ${REPORT_TIMEOUT_MS / 1000} s`);
                failures += 1;
                continue;
            }
            console.log(`\n${name}: ${report.userAgent}`);
            if (report.results.length === 0) {
                console.log('  FAIL the page reported no checks');
                failures += 1;
            }
            for (const result of report.results) {
                console.log(`  ${result.ok ? 'OK  ' : 'FAIL'} ${result.name}${result.ok ? '' : `\n         ${result.detail}`}`);
                if (!result.ok) failures += 1;
            }
        }
    } finally {
        // Only the browsers this script started.
        for (const child of children) child.kill();
        server.close();
        await new Promise((resolve) => setTimeout(resolve, 500));
        fs.rmSync(workDir, { recursive: true, force: true });
    }
    console.log(`\ncrypto-browser: ${failures === 0 ? 'all checks passed' : `${failures} failed`}`);
    process.exit(Math.min(failures, 255));
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});
