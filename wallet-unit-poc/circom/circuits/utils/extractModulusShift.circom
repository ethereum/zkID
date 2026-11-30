pragma circom 2.2.3;

include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "@zk-email/circuits/utils/array.circom";

/// @title ExtractModulusShift
/// @notice Reads an RSA public key modulus from a DER-encoded certificate. It
///         shifts the TBS once so that the modulus INTEGER starts at index 0,
///         pins the INTEGER header 02 82 01 01 00 (tag, length 257, zero sign
///         byte) and packs the following 256 bytes into limbs.
/// @param windowLen    Bytes of the TBS that must contain the whole INTEGER.
///                     CertChain uses 768: LocateModulus puts the tag at most
///                     at 493, so the INTEGER ends by byte 754.
/// @param n            Bits per RSA limb (121)
/// @param k            Number of limbs (17)
/// @param modulusBits  RSA key size in bits (2048)
/// @input in                TBS bytes [0, windowLen)
/// @input modulusTagOffset  Offset of the INTEGER tag; the circuit enforces
///                          modulusTagOffset + 261 <= windowLen
/// @output out              Modulus as k limbs of n bits, least significant
///                          limb first, as RSAVerifier65537(n, k) expects
/// @dev The caller must ensure the INTEGER lies inside the signed TBS
///      (AssertSliceInTBS).
template ExtractModulusShift(windowLen, n, k, modulusBits) {
    assert(modulusBits == 2048);  // the pinned header encodes length 257
    var modulusBytes = modulusBits \ 8;
    var headerBytes = 5;
    var intBytes = headerBytes + modulusBytes;
    var offsetBits = log2Ceil(windowLen);
    assert(intBytes <= windowLen);

    signal input in[windowLen];
    signal input modulusTagOffset;
    signal output out[k];

    // VarShiftLeft range-checks the shift: modulusTagOffset < 2^offsetBits.
    component shift = VarShiftLeft(windowLen, intBytes);
    for (var i = 0; i < windowLen; i++) {
        shift.in[i] <== in[i];
    }
    shift.shift <== modulusTagOffset;

    // The shift is a rotation, so the INTEGER must end inside the window, or
    // its tail would be read from the start of `in`. Both operands are below
    // 2^(offsetBits + 1).
    component fits = LessEqThan(offsetBits + 1);
    fits.in[0] <== modulusTagOffset + intBytes;
    fits.in[1] <== windowLen;
    fits.out === 1;

    // INTEGER, length 257, one zero sign byte.
    var header[5] = [0x02, 0x82, 0x01, 0x01, 0x00];
    for (var i = 0; i < headerBytes; i++) {
        shift.out[i] === header[i];
    }

    // Big-endian bytes to bits, most significant first. Num2Bits(8) also
    // rejects non-bytes.
    component byte2bits[modulusBytes];
    signal bits[modulusBits];
    for (var i = 0; i < modulusBytes; i++) {
        byte2bits[i] = Num2Bits(8);
        byte2bits[i].in <== shift.out[headerBytes + i];
        for (var j = 0; j < 8; j++) {
            bits[i * 8 + j] <== byte2bits[i].out[7 - j];
        }
    }

    // Limbs, least significant first; bits above modulusBits are zero.
    component b2n[k];
    for (var i = 0; i < k; i++) {
        b2n[i] = Bits2Num(n);
        for (var j = 0; j < n; j++) {
            var bitPos = i * n + j;
            if (bitPos < modulusBits) {
                b2n[i].in[j] <== bits[modulusBits - 1 - bitPos];
            } else {
                b2n[i].in[j] <== 0;
            }
        }
        out[i] <== b2n[i].out;
    }
}
