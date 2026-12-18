/**
 * PinChat MLS - ciphersuite profile.
 *
 * We commit to a single MLS ciphersuite end-to-end so the protocol stays
 * auditable and implementable with WebCrypto alone, with no vendored
 * cryptographic libraries.
 *
 *   Ciphersuite 0x0007 - MLS_256_DHKEMP384_AES256GCM_SHA384_P384
 *     KEM        : DHKEM(P-384, HKDF-SHA384)     kem_id  = 0x0011
 *     KDF        : HKDF-SHA384                   kdf_id  = 0x0002
 *     AEAD       : AES-256-GCM                   aead_id = 0x0002
 *     Signature  : ECDSA over P-384 with SHA-384
 *
 * Rationale:
 *   - P-384 and AES-GCM are the primitives of the PinChat 1:1 crypto (see
 *     crypto.js, double-ratchet.js, ecdh.js). No curve is used by group
 *     chats that the 1:1 path does not use.
 *   - Every primitive is available natively through the WebCrypto
 *     `SubtleCrypto` interface, so the implementation stays bundler-free
 *     and has no external JavaScript dependency.
 *   - Ciphersuite 0x0007 is a first-class citizen of RFC 9420, with IETF
 *     test vectors.
 *
 * Up to PinChat 0.9.4 the profile was 0x0002
 * (MLS_128_DHKEMP256_AES128GCM_SHA256_P256). It was replaced when the
 * 256-bit curves were retired; a 0x0002 KeyPackage or Welcome is refused.
 */
(function (root, factory) {
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = factory();
    } else {
        root.MLS = root.MLS || {};
        root.MLS.Ciphersuite = factory();
    }
})(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    const CIPHERSUITE_ID = 0x0007;
    const KEM_ID = 0x0011;
    const KDF_ID = 0x0002;
    const AEAD_ID = 0x0002;

    // Lengths, in bytes, for the chosen primitives.
    const LENGTHS = Object.freeze({
        Nh: 48,    // HKDF-SHA384 output
        Nk: 32,    // AES-256 key
        Nn: 12,    // AES-GCM nonce
        Nt: 16,    // AES-GCM auth tag
        Npk: 97,   // P-384 uncompressed public key (0x04 || X || Y)
        Nsk: 48,   // P-384 private scalar
        Nsecret: 48, // DHKEM shared secret (HKDF output width)
        Nsig: 96,  // ECDSA P-384 raw r||s signature
    });

    /**
     * HPKE suite_id for RFC 9180 labeled operations:
     *   suite_id = "HPKE" || I2OSP(kem_id,2) || I2OSP(kdf_id,2) || I2OSP(aead_id,2)
     */
    function hpkeSuiteId() {
        const prefix = new TextEncoder().encode('HPKE');
        const out = new Uint8Array(prefix.length + 6);
        out.set(prefix, 0);
        out[prefix.length + 0] = (KEM_ID >> 8) & 0xff;
        out[prefix.length + 1] = KEM_ID & 0xff;
        out[prefix.length + 2] = (KDF_ID >> 8) & 0xff;
        out[prefix.length + 3] = KDF_ID & 0xff;
        out[prefix.length + 4] = (AEAD_ID >> 8) & 0xff;
        out[prefix.length + 5] = AEAD_ID & 0xff;
        return out;
    }

    /**
     * DHKEM suite_id for RFC 9180 labeled operations at the KEM layer:
     *   kem_suite_id = "KEM" || I2OSP(kem_id, 2)
     */
    function kemSuiteId() {
        const prefix = new TextEncoder().encode('KEM');
        const out = new Uint8Array(prefix.length + 2);
        out.set(prefix, 0);
        out[prefix.length + 0] = (KEM_ID >> 8) & 0xff;
        out[prefix.length + 1] = KEM_ID & 0xff;
        return out;
    }

    /**
     * MLS application-level label prefix (RFC 9420 §8):
     *   MLS-v1 labels are used outside HPKE itself.
     */
    const MLS_LABEL_PREFIX = 'MLS 1.0 ';

    return Object.freeze({
        CIPHERSUITE_ID,
        KEM_ID,
        KDF_ID,
        AEAD_ID,
        LENGTHS,
        MLS_LABEL_PREFIX,
        hpkeSuiteId,
        kemSuiteId,
    });
});
