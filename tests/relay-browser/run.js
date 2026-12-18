#!/usr/bin/env node
/**
 * Do the client and the relay still work together?
 *
 * The Node suite runs the client against a stand-in for the relay, and the
 * relay's own tests send it frames written by hand. Neither meets the other.
 * This test starts the relay from the working tree, opens the real pages in
 * a headless Chromium, and has them talk through it:
 *
 *   1. a 1:1 room: created on the home page, joined through the invite link,
 *      handshake, the same security code on both sides, a message each way;
 *   2. a group room: creator and two members joined through the invite link
 *      (KeyPackage, Add Commit, Welcome through the relay), a message from
 *      the creator and one from the member that joined last.
 *
 * What it guards are the places where relay and client must agree on a
 * size or a hash: the header caps of a 1:1 message, the KeyPackage reference
 * the relay computes and the client sends, and the limits on MLS controls.
 *
 * Not part of CI: it needs Chromium, Node 22 or later, and the relay built
 * with `cargo build` (target/debug/pinchat).
 *
 * Usage:
 *   node tests/relay-browser/run.js
 *     RELAY_BIN   another relay binary
 *     CHROMIUM    another browser binary
 *
 * Exit status is the number of failed expectations.
 */

'use strict';

const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const { launchChromium } = require('../extension-browser/lib/chromium');

const repoRoot = path.join(__dirname, '..', '..');
const relayBinary = process.env.RELAY_BIN || path.join(repoRoot, 'target', 'debug', 'pinchat');

let failures = 0;
function expect(condition, label, detail) {
    if (condition) {
        console.log(`    ok      ${label}`);
    } else {
        failures += 1;
        console.log(`    FAILED  ${label}${detail === undefined ? '' : `\n            ${detail}`}`);
    }
}

function freePort() {
    return new Promise((resolve, reject) => {
        const server = net.createServer();
        server.on('error', reject);
        server.listen(0, '127.0.0.1', () => {
            const { port } = server.address();
            server.close(() => resolve(port));
        });
    });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(what, probe, timeoutMs = 45000) {
    const deadline = Date.now() + timeoutMs;
    let last;
    while (Date.now() < deadline) {
        try {
            last = await probe();
            if (last) return last;
        } catch (err) {
            last = err.message;
        }
        await sleep(250);
    }
    throw new Error(`timed out waiting for ${what} (last: ${JSON.stringify(last)})`);
}

async function startRelay(port) {
    if (!fs.existsSync(relayBinary)) {
        throw new Error(`no relay binary at ${relayBinary}: run cargo build first`);
    }
    const log = [];
    const child = spawn(relayBinary, [], {
        cwd: repoRoot,
        env: {
            ...process.env,
            PRIVACY_MODE: 'development',
            ALLOW_ANONYMOUS: 'true',
            FORCE_HTTP: 'true',
            GROUP_CHAT_ENABLED: 'true',
            HOST: '127.0.0.1',
            PORT: String(port),
            // The relay refuses a WebSocket from an origin it was not told of.
            CORS_ALLOWED_ORIGINS: `http://localhost:${port}`,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    for (const stream of [child.stdout, child.stderr]) {
        stream.on('data', (chunk) => { log.push(chunk.toString()); });
    }
    await waitFor('the relay to listen', () => new Promise((resolve) => {
        const socket = net.connect(port, '127.0.0.1');
        socket.on('connect', () => { socket.destroy(); resolve(true); });
        socket.on('error', () => resolve(false));
    }), 20000);
    return { child, log };
}

// What a chat tab knows, read from the page's own store.
const STATE = `() => {
    if (typeof Alpine === 'undefined' || !Alpine.store('chatRoom')) return null;
    const s = Alpine.store('chatRoom');
    return {
        connected: s.connected,
        roomType: s.roomType,
        pfsActive: s.pfsActive,
        sas: s.sas ? s.sas.hex : null,
        sasVersion: s.sas ? s.sas.version : null,
        sasStatus: s.sasVerificationStatus,
        mlsReady: s.mlsReady,
        peers: (s.groupPeers || []).length,
        error: s.error || '',
        texts: s.messages.filter((m) => m.type !== 'system').map((m) => m.text),
        system: s.messages.filter((m) => m.type === 'system').map((m) => m.text),
    };
}`;

async function createRoom(tab, origin, roomType) {
    await tab.goto(`${origin}/`);
    await waitFor('the home page', () => tab.eval(
        `() => typeof Alpine !== 'undefined' && Boolean(Alpine.store('homepage')) && Boolean(document.querySelector('form'))`,
    ));
    await tab.eval(`() => {
        Alpine.store('homepage').roomType = ${JSON.stringify(roomType)};
        document.querySelector('form').requestSubmit();
    }`);
    await waitFor(`the ${roomType} room page`, async () => {
        const state = await tab.eval(STATE);
        return state && state.connected && state.roomType ? state : null;
    }, 90000);
}

const inviteLink = (tab) => tab.eval(`() => Alpine.store('chatRoom').buildInviteLink()`);

async function say(tab, text) {
    await tab.eval(`() => {
        const s = Alpine.store('chatRoom');
        s.messageInput = ${JSON.stringify(text)};
        return s.sendMessage();
    }`);
}

const sees = (tab, text) => waitFor(`"${text}" to arrive`, async () => {
    const state = await tab.eval(STATE);
    return state && state.texts.includes(text);
});

async function oneToOne(browser, origin) {
    console.log('\n[1:1] a room created on the home page and joined through its invite link');
    const alice = await browser.newTab();
    const bob = await browser.newTab();
    await createRoom(alice, origin, 'onetoone');
    const link = await inviteLink(alice);
    expect(/#/.test(link || ''), 'the creator has an invite link with a key in the fragment');
    await bob.goto(link);

    const secure = async (tab) => waitFor('the handshake', async () => {
        const state = await tab.eval(STATE);
        return state && state.pfsActive && state.sas ? state : null;
    });
    const [a, b] = [await secure(alice), await secure(bob)];
    expect(a.sas === b.sas, 'both sides show the same security code', `${a.sas} / ${b.sas}`);
    expect(a.sasVersion === 5, 'the security code is SAS v5', a.sasVersion);

    for (const tab of [alice, bob]) {
        await tab.eval(`() => { const s = Alpine.store('chatRoom'); return s.handleSasVerified(s.sas.hex); }`);
    }
    await say(alice, 'from the creator');
    await sees(bob, 'from the creator');
    expect(true, 'a message from the creator reaches the peer through the relay');
    await say(bob, 'from the peer');
    await sees(alice, 'from the peer');
    expect(true, 'the answer comes back, across a DH ratchet step');
    await say(alice, 'a third one');
    await sees(bob, 'a third one');
    expect(true, 'and a further message after the ratchet turned');
    for (const [name, tab] of [['creator', alice], ['peer', bob]]) {
        const state = await tab.eval(STATE);
        expect(state.error === '', `no error on the ${name}'s page`, state.error);
    }
    await alice.close();
    await bob.close();
}

async function group(browser, origin) {
    console.log('\n[group] a group of three through the relay');
    const creator = await browser.newTab();
    await createRoom(creator, origin, 'group');
    // A group link carries the group and creator-key pins next to the key,
    // and exists once the creator has made the group.
    await waitFor('the creator to have its group', () => creator.eval(
        `() => Boolean(window.cryptoManager.getInviteFragment({ requireMlsPins: true }))`,
    ));
    const link = await inviteLink(creator);
    expect(/#/.test(link || ''), 'the creator has an invite link with the group pins');

    const members = [];
    for (const name of ['first member', 'second member']) {
        const tab = await browser.newTab();
        await tab.goto(link);
        await waitFor(`the ${name} to be admitted`, async () => {
            const state = await tab.eval(STATE);
            return state && state.mlsReady;
        }, 90000);
        expect(true, `the ${name} is admitted: KeyPackage, Add Commit and Welcome passed the relay`);
        members.push(tab);
    }
    await waitFor('the creator to see both members', async () => (await creator.eval(STATE)).peers === 2);
    expect(true, 'the creator lists two other members');

    await say(creator, 'from the creator');
    await sees(members[0], 'from the creator');
    await sees(members[1], 'from the creator');
    expect(true, 'a message from the creator reaches both members');
    await say(members[1], 'from the last member');
    await sees(creator, 'from the last member');
    await sees(members[0], 'from the last member');
    expect(true, 'a message from the member that joined last reaches the other two');
    for (const [name, tab] of [['creator', creator], ['first member', members[0]], ['second member', members[1]]]) {
        const state = await tab.eval(STATE);
        expect(state.error === '', `no error on the ${name}'s page`, state.error);
    }
    for (const tab of [creator, ...members]) await tab.close();
}

async function main() {
    const port = await freePort();
    const origin = `http://localhost:${port}`;
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pinchat-relay-browser-'));
    let relay;
    let browser;
    try {
        relay = await startRelay(port);
        browser = await launchChromium({ extensions: [], workDir, httpsPort: port, hosts: [] });
        console.log(`relay ${path.relative(repoRoot, relayBinary)} on ${origin}, ${browser.version}`);
        for (const scenario of [oneToOne, group]) {
            try {
                await scenario(browser, origin);
            } catch (err) {
                expect(false, 'the scenario runs to its end', err.message);
            }
        }
    } finally {
        if (browser) await browser.close();
        // Only the relay this script started.
        if (relay) relay.child.kill();
        await sleep(300);
        fs.rmSync(workDir, { recursive: true, force: true });
    }
    if (failures > 0 && relay) {
        console.log('\nlast lines of the relay log:');
        console.log(relay.log.join('').split('\n').slice(-25).join('\n'));
    }
    console.log(`\nrelay-browser: ${failures === 0 ? 'all expectations met' : `${failures} failed`}`);
    process.exit(Math.min(failures, 255));
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});
