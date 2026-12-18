/**
 * PinChat MLS - public P-384 point helpers.
 *
 * TreeKEM's deterministic DHKEM DeriveKeyPair starts from a secret scalar,
 * but JavaScript must never multiply that scalar with hand-written BigInt
 * curve code. hpke.js imports the scalar as an opaque, non-extractable
 * PKCS#8 WebCrypto key and asks the native ECDH implementation for the
 * public x-coordinate.
 *
 * Recovering y from a public x-coordinate is ordinary point decompression:
 * P-384's field prime is 3 mod 4, so y = rhs^((p+1)/4) mod p. The two
 * possible signs are returned to hpke.js, which selects the matching one
 * using native ECDSA sign/verify. Every BigInt operation in this module is
 * therefore performed only on public curve coordinates or fixed constants,
 * never on a TreeKEM/path-secret scalar.
 */
(function (root, factory) {
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = factory();
    } else {
        root.MLS = root.MLS || {};
        root.MLS.P384 = factory();
    }
})(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    // NIST P-384 (secp384r1) domain parameters, FIPS 186-5 / SEC 2.
    const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn;
    const N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
    const A = P - 3n;
    const B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn;
    const GX = 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n;
    const GY = 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn;
    // Width in bytes of a field element and of a scalar.
    const COORD_LEN = 48;
    // Uncompressed point: 0x04 || X || Y.
    const POINT_LEN = 1 + 2 * COORD_LEN;

    function mod(value) {
        const reduced = value % P;
        return reduced < 0n ? reduced + P : reduced;
    }

    function multiply(a, b) {
        return mod(a * b);
    }

    function square(value) {
        return multiply(value, value);
    }

    // The exponent is the fixed public constant (P + 1) / 4.
    function powPublic(base, exponent) {
        let result = 1n;
        let factor = mod(base);
        let remaining = exponent;
        while (remaining > 0n) {
            if ((remaining & 1n) !== 0n) result = multiply(result, factor);
            factor = square(factor);
            remaining >>= 1n;
        }
        return result;
    }

    /** Serialize a BigInt into out[offset..offset+length] big-endian. */
    function writeBigUint(value, out, offset, length) {
        let remaining = value;
        for (let i = length - 1; i >= 0; i -= 1) {
            out[offset + i] = Number(remaining & 0xffn);
            remaining >>= 8n;
        }
        if (remaining !== 0n) {
            throw new Error('p384: value does not fit requested width');
        }
    }

    /** Parse a public big-endian byte array into a BigInt. */
    function bytesToBigInt(bytes) {
        let value = 0n;
        for (let i = 0; i < bytes.length; i += 1) {
            value = (value << 8n) | BigInt(bytes[i]);
        }
        return value;
    }

    function uncompressedPoint(x, y) {
        const out = new Uint8Array(POINT_LEN);
        out[0] = 0x04;
        writeBigUint(x, out, 1, COORD_LEN);
        writeBigUint(y, out, 1 + COORD_LEN, COORD_LEN);
        return out;
    }

    function generatorBytes() {
        return uncompressedPoint(GX, GY);
    }

    /**
     * Return the two possible uncompressed P-384 points for a public
     * x-coordinate. Throws when x is out of range or not on the curve.
     */
    function publicKeyCandidatesFromX(xBytes) {
        if (!(xBytes instanceof Uint8Array) || xBytes.length !== COORD_LEN) {
            throw new Error('p384: x-coordinate must be 48 bytes');
        }
        const x = bytesToBigInt(xBytes);
        if (x >= P) throw new Error('p384: x-coordinate out of range');
        const rhs = mod(multiply(square(x), x) + multiply(A, x) + B);
        const y = powPublic(rhs, (P + 1n) >> 2n);
        if (square(y) !== rhs) {
            throw new Error('p384: x-coordinate is not on the curve');
        }
        const negY = mod(-y);
        if (negY === y) {
            throw new Error('p384: ambiguous point with zero y-coordinate');
        }
        return [
            uncompressedPoint(x, y),
            uncompressedPoint(x, negY),
        ];
    }

    return Object.freeze({
        P,
        N,
        A,
        B,
        GX,
        GY,
        COORD_LEN,
        POINT_LEN,
        generatorBytes,
        publicKeyCandidatesFromX,
        bytesToBigInt,
    });
});
