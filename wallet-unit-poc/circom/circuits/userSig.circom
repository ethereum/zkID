pragma circom 2.2.3;

include "rs256.circom";
include "components/pkCommit.circom";

/// @title Verify31ByteSignature
/// @notice RSA-SHA256 signature over exactly one 31-byte message, given as its
///         64-byte SHA-256-padded block. Outputs the message packed
///         little-endian into one field element.
///
/// @param n  RSA limb bits (e.g. 121)
/// @param k  RSA limb count (17 for 2048-bit)
template Verify31ByteSignature(n, k) {
    signal input tbs[64];
    signal input modulus[k];
    signal input signature[k];

    signal output packed;

    // Pin tbs[31..64] to the canonical SHA-256 padding for a 31-byte message
    // (0x80 marker, zeros, 8-byte big-endian bit length 248 = 0xF8), so the
    // signature is a function of (card, tbs[0..31]).
    tbs[31] === 0x80;
    for (var i = 32; i < 63; i++) {
        tbs[i] === 0;
    }
    tbs[63] === 0xF8;

    CertRSA256Verify(64, n, k)(tbs, 64, modulus, signature);

    // Byte-range of tbs[i] is enforced inside CertRSA256Verify.
    component packer = PackBytes(31, 64);
    for (var i = 0; i < 64; i++) {
        packer.in[i] <== tbs[i];
    }
    packed <== packer.out[0];
}

/// @title UserSigRSA256
/// @notice Circuit B of the CertChain + UserSig pair. The card signs two
///         31-byte messages with one key: the app_id, which yields
///         `nullifier`, and a per-session message from the verifier, which
///         shows the card was present for this session. Both signatures are
///         checked against the key committed in `pkCommit`.
///
///         The verifier must check that `appIdPacked` is its own app_id and
///         `challengePacked` is the message it issued for this session, and
///         must never issue a session message equal to an app_id.
///
/// @param n  RSA limb bits (e.g. 121)
/// @param k  RSA limb count (17 for 2048-bit)
template UserSigRSA256(n, k) {
    signal input appIdTbs[64];
    signal input appIdSignature[k];

    signal input challengeTbs[64];
    signal input challengeSignature[k];

    signal input userPkLimbs[k];

    // Must match CertChainRSA256's pkBlind.
    signal input pkBlind;

    signal output pkCommit;
    signal output nullifier;
    signal output appIdPacked;
    signal output challengePacked;

    appIdPacked <== Verify31ByteSignature(n, k)(appIdTbs, userPkLimbs, appIdSignature);
    challengePacked <== Verify31ByteSignature(n, k)(challengeTbs, userPkLimbs, challengeSignature);

    component pkHash = ChunkedPoseidonP256(k + 1);
    for (var i = 0; i < k; i++) {
        pkHash.inputs[i] <== userPkLimbs[i];
    }
    pkHash.inputs[k] <== pkBlind;
    pkCommit <== pkHash.out;

    // Only the app_id signature, so the same card and app_id always give the
    // same nullifier.
    component nullifierHash = ChunkedPoseidonP256(k);
    for (var i = 0; i < k; i++) {
        nullifierHash.inputs[i] <== appIdSignature[i];
    }
    nullifier <== nullifierHash.out;
}
