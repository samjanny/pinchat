# Wycheproof test vectors (vendored)

Source: [C2SP/wycheproof](https://github.com/C2SP/wycheproof)
Commit: `6d9d6de30f02e229dfc160323722c3ddac866181`
License: Apache-2.0

## Files

- `ecdsa_secp384r1_sha384_p1363_test.json` - ECDSA P-384 / SHA-384, P1363 signature format (raw `r||s`, matches WebCrypto)
- `hkdf_sha256_test.json` - HKDF-SHA256, RFC 5869 coverage incl. edge cases
- `hkdf_sha384_test.json` - HKDF-SHA384, same coverage for the MLS ciphersuite KDF

Used by `tests/test-wycheproof.js` to validate the PinChat `IdentityKeyManager.verify` and `DoubleRatchet.hkdf` wrappers, and by `tests/test-mls-hpke.js` to validate the HKDF-SHA384 that the MLS modules build from HMAC.

All three files come from `testvectors_v1/` at the commit above.

To refresh: re-run the snippet in `CHANGELOG.md` for the relevant version and bump the commit hash above.
