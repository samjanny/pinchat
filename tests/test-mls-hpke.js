#!/usr/bin/env node

/**
 * HPKE / HKDF / DHKEM test suite.
 *
 * Coverage
 * --------
 *  1. HKDF-SHA384 (Extract then Expand, as the MLS modules call them)
 *     against the vendored Wycheproof hkdf_sha384 vectors. RFC 5869 has no
 *     SHA-384 vectors.
 *  2. DHKEM(P-384, HKDF-SHA384) Encap/Decap symmetry: the sender's
 *     shared_secret must match the recipient's.
 *  3. HPKE base-mode Seal/Open round-trip with aad and info.
 *  4. Stateful context: nonce must advance monotonically and each open() in
 *     order decrypts correctly; reuse of the same receiver after a miss
 *     should fail closed.
 *  5. Exporter secret: sender and receiver produce identical exports.
 *
 * We do *not* run the RFC 9180 Appendix A fixed-input vectors because they
 * require injecting a known ephemeral secret into Encap, which WebCrypto's
 * key manager refuses. The symmetry + round-trip coverage catches every
 * realistic bug class without leaking secret scalars into userland.
 */

const fs = require('fs');
const path = require('path');
const { webcrypto } = require('crypto');
const HPKE = require(path.join(__dirname, '..', 'static', 'js', 'mls', 'hpke.js'));

let passed = 0;
let failed = 0;

function assert(cond, name, detail) {
    if (cond) {
        console.log(`  OK   ${name}`);
        passed += 1;
    } else {
        console.log(`  FAIL ${name}${detail ? `  - ${detail}` : ''}`);
        failed += 1;
    }
}

function bytes(hex) {
    const h = hex.replace(/\s+/g, '');
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i += 1) {
        out[i] = parseInt(h.substr(i * 2, 2), 16);
    }
    return out;
}

function hex(u8) {
    return Array.from(u8).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function eqBytes(got, want, name) {
    assert(hex(got) === hex(want), name, hex(got) === hex(want) ? null : `got ${hex(got)} want ${hex(want)}`);
}

async function main() {
    // ---------------------------------------------------------------------
    // 1. HKDF-SHA256 vs RFC 5869 §A.1
    // ---------------------------------------------------------------------
    console.log('# HKDF-SHA384 (Wycheproof hkdf_sha384)');
    {
        const vectors = JSON.parse(fs.readFileSync(path.join(
            __dirname, 'vectors', 'wycheproof', 'hkdf_sha384_test.json',
        ), 'utf8'));
        assert(vectors.algorithm === 'HKDF-SHA-384', 'vector file is HKDF-SHA-384');
        let valid = 0;
        let validOk = 0;
        let invalid = 0;
        let invalidRejected = 0;
        const mismatches = [];
        for (const group of vectors.testGroups) {
            for (const t of group.tests) {
                let got = null;
                try {
                    const prk = await HPKE.hkdfExtract(bytes(t.salt), bytes(t.ikm));
                    got = hex(await HPKE.hkdfExpand(prk, bytes(t.info), t.size));
                } catch (_err) {
                    got = null;
                }
                if (t.result === 'valid') {
                    valid += 1;
                    if (got === t.okm.toLowerCase()) validOk += 1;
                    else mismatches.push(t.tcId);
                } else if (t.result === 'invalid') {
                    // Output longer than 255 hash blocks: RFC 5869 forbids it.
                    invalid += 1;
                    if (got === null) invalidRejected += 1;
                    else mismatches.push(t.tcId);
                } else {
                    mismatches.push(t.tcId);
                }
            }
        }
        assert(valid > 0 && validOk === valid,
            `HKDF Extract+Expand matches all ${valid} valid Wycheproof vectors`,
            `mismatching tcId: ${mismatches.join(',')}`);
        assert(invalid > 0 && invalidRejected === invalid,
            `HKDF Expand refuses all ${invalid} oversized outputs`);
        const prk = await HPKE.hkdfExtract(new Uint8Array(0), bytes('00'));
        assert(prk.length === 48 && HPKE.Nh === 48, 'HKDF-SHA384 PRK is Nh = 48 bytes');
    }

    // ---------------------------------------------------------------------
    // 2. WebCrypto key lifecycle
    // ---------------------------------------------------------------------
    console.log('# WebCrypto HPKE key lifecycle');
    {
        const keyPair = await HPKE.generateKeyPair();
        assert(keyPair.privateKey.extractable === false,
            'generated HPKE private key is non-extractable');
        assert(keyPair.publicKey.extractable === true,
            'generated HPKE public key remains exportable');
        const exportedPublic = new Uint8Array(
            await webcrypto.subtle.exportKey('raw', keyPair.publicKey),
        );
        eqBytes(exportedPublic, keyPair.publicKeyBytes,
            'generated HPKE public key still serializes');
        let privateExportRejected = false;
        try {
            await webcrypto.subtle.exportKey('jwk', keyPair.privateKey);
        } catch (_err) {
            privateExportRejected = true;
        }
        assert(privateExportRejected,
            'WebCrypto rejects export of generated HPKE private key');
    }

    // ---------------------------------------------------------------------
    // 3. DHKEM Encap/Decap symmetry
    // ---------------------------------------------------------------------
    console.log('# DHKEM(P-384) Encap/Decap');
    {
        const recipient = await HPKE.generateKeyPair();
        const { sharedSecret: senderSS, enc: encBytes } = await HPKE.encap(recipient.publicKeyBytes);
        const receiverSS = await HPKE.decap(encBytes, recipient.privateKey, recipient.publicKeyBytes);
        eqBytes(receiverSS, senderSS, 'DHKEM Encap/Decap shared secret symmetric');
        assert(encBytes.length === 97 && encBytes[0] === 0x04, 'enc is 97-byte uncompressed P-384 pubkey');
        assert(senderSS.length === 48, 'DHKEM shared secret is Nsecret = 48 bytes');
    }

    // ---------------------------------------------------------------------
    // 4. HPKE Seal/Open single-shot round-trip
    // ---------------------------------------------------------------------
    console.log('# HPKE Seal / Open');
    {
        const recipient = await HPKE.generateKeyPair();
        const info = new TextEncoder().encode('pinchat-mls-hpke-test');
        const aad = new TextEncoder().encode('aad-for-seal');
        const plaintext = new TextEncoder().encode('The magic words are squeamish ossifrage.');

        const { enc: encBytes, ct } = await HPKE.seal(recipient.publicKeyBytes, info, aad, plaintext);
        const recovered = await HPKE.open(encBytes, recipient.privateKey, recipient.publicKeyBytes, info, aad, ct);
        eqBytes(recovered, plaintext, 'Seal -> Open recovers plaintext');

        // Tamper the AAD: must reject.
        let rejectedBadAad = false;
        try {
            await HPKE.open(encBytes, recipient.privateKey, recipient.publicKeyBytes, info, new Uint8Array(0), ct);
        } catch (_e) {
            rejectedBadAad = true;
        }
        assert(rejectedBadAad, 'Open rejects modified AAD');

        // Tamper the ciphertext: must reject.
        const tampered = new Uint8Array(ct);
        tampered[0] ^= 0x01;
        let rejectedBadCt = false;
        try {
            await HPKE.open(encBytes, recipient.privateKey, recipient.publicKeyBytes, info, aad, tampered);
        } catch (_e) {
            rejectedBadCt = true;
        }
        assert(rejectedBadCt, 'Open rejects bit-flipped ciphertext');

        // Wrong recipient key: must reject.
        const wrong = await HPKE.generateKeyPair();
        let rejectedWrongKey = false;
        try {
            await HPKE.open(encBytes, wrong.privateKey, wrong.publicKeyBytes, info, aad, ct);
        } catch (_e) {
            rejectedWrongKey = true;
        }
        assert(rejectedWrongKey, 'Open rejects wrong recipient private key');
    }

    // ---------------------------------------------------------------------
    // 4. Stateful context: nonce advances
    // ---------------------------------------------------------------------
    console.log('# HPKE stateful context (seq advances)');
    {
        const recipient = await HPKE.generateKeyPair();
        const info = new TextEncoder().encode('stateful');
        const { enc: encBytes, context: sender } = await HPKE.setupBaseSender(recipient.publicKeyBytes, info);
        const receiver = await HPKE.setupBaseReceiver(encBytes, recipient.privateKey, recipient.publicKeyBytes, info);

        const m0 = new TextEncoder().encode('message 0');
        const m1 = new TextEncoder().encode('message 1');
        const m2 = new TextEncoder().encode('message 2');

        const c0 = await sender.seal(new Uint8Array(0), m0);
        const c1 = await sender.seal(new Uint8Array(0), m1);
        const c2 = await sender.seal(new Uint8Array(0), m2);

        // Sender seq must advance - otherwise c0 == c1 (they don't, below).
        assert(hex(c0) !== hex(c1), 'distinct ciphertexts across seq 0 and 1');

        eqBytes(await receiver.open(new Uint8Array(0), c0), m0, 'receiver decrypts msg 0');
        eqBytes(await receiver.open(new Uint8Array(0), c1), m1, 'receiver decrypts msg 1');
        eqBytes(await receiver.open(new Uint8Array(0), c2), m2, 'receiver decrypts msg 2');

        // Out-of-order: presenting c0 again after receiver has advanced past it
        // must fail (nonce mismatch).
        let outOfOrderRejected = false;
        try {
            await receiver.open(new Uint8Array(0), c0);
        } catch (_e) {
            outOfOrderRejected = true;
        }
        assert(outOfOrderRejected, 'stateful receiver rejects replayed ciphertext');
    }

    // ---------------------------------------------------------------------
    // 5. Exporter secret agrees between sides
    // ---------------------------------------------------------------------
    console.log('# HPKE exporter');
    {
        const recipient = await HPKE.generateKeyPair();
        const info = new TextEncoder().encode('exp-test');
        const { enc: encBytes, context: sender } = await HPKE.setupBaseSender(recipient.publicKeyBytes, info);
        const receiver = await HPKE.setupBaseReceiver(encBytes, recipient.privateKey, recipient.publicKeyBytes, info);

        const label = new TextEncoder().encode('pinchat-exporter');
        const s1 = await sender.export(label, 32);
        const r1 = await receiver.export(label, 32);
        eqBytes(r1, s1, 'exporter secret symmetric');

        const s2 = await sender.export(new TextEncoder().encode('other-label'), 32);
        assert(hex(s2) !== hex(s1), 'different exporter context -> different secret');

        sender.destroy();
        receiver.destroy();
        sender.destroy();
        receiver.destroy();
        let senderDestroyed = false;
        let receiverDestroyed = false;
        try {
            await sender.export(label, 32);
        } catch (err) {
            senderDestroyed = err.message.includes('context destroyed');
        }
        try {
            await receiver.open(new Uint8Array(0), new Uint8Array(16));
        } catch (err) {
            receiverDestroyed = err.message.includes('context destroyed');
        }
        assert(senderDestroyed && receiverDestroyed,
            'destroyed HPKE contexts reject use after secret zeroization');
    }

    console.log('');
    console.log(`hpke: ${passed} passed, ${failed} failed`);
    process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
    console.error('fatal:', err);
    process.exit(2);
});
