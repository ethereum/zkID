pragma circom 2.2.3;

include "rs256.circom";
include "components/pkCommit.circom";
include "utils/extractModulusShift.circom";

/// @title CertChainRSA256
/// @notice Circuit A of the CertChain + UserSig pair. Proves: "I hold a
///         non-revoked, MOICA-issued cert whose RSA public key hashes (with
///         pkBlind) to pkCommit." Issuer RSA params are separate from user
///         params so MOICA-G3's 4096-bit CA can certify a 2048-bit user key.
///         pkCommit is computed over kUser limbs so it byte-matches
///         UserSigRSA256's; the verifier checks `pk_commit_A == pk_commit_B`
///         to prevent proof-mixing.
///
/// @param maxMessageLength    Max TBS / cert byte length (1536)
/// @param n                   RSA limb bits (e.g. 121)
/// @param kIssuer            Issuer RSA limb count (17 for G2, 34 for G3)
/// @param modulusBitsIssuer   Issuer RSA key bits (2048 for G2, 4096 for G3)
/// @param kUser              User RSA limb count (always 17 — MOICA user keys are 2048-bit)
/// @param modulusBitsUser     User RSA key bits (always 2048)
/// @param smtDepth            SMT non-membership proof depth (e.g. 128)
/// @param maxSerialNumberLength  Max cert serial bytes (e.g. 16)
template CertChainRSA256(
    maxMessageLength,
    n,
    kIssuer,
    modulusBitsIssuer,
    kUser,
    modulusBitsUser,
    smtDepth,
    maxSerialNumberLength
) {
    // === Issuer (cert chain) — sized to kIssuer ===
    signal input issuerTbs[maxMessageLength];
    signal input issuerTbsLength;
    signal input actualIssuerTbsLength;
    signal input issuerRsaModulus[kIssuer];
    signal input issuerRsaSignature[kIssuer];

    // === Revocation (SMT non-membership) ===
    signal input smtRoot;
    signal input serialNumber;
    signal input smtSiblings[smtDepth];
    signal input smtOldKey;
    signal input smtOldValue;
    signal input smtIsOld0;

    // === Validity ===
    // Verifier-supplied time as the decimal integer YYMMDDHHMMSS (UTC).
    signal input currentTime;

    // === Linking (private; same value used in UserSigRSA256) ===
    signal input pkBlind;

    // === Outputs ===
    signal output pkCommit;

    // AssertSliceInTBS needs actualIssuerTbsLength fit in 13 bits.
    component tlRange = Num2Bits(13);
    tlRange.in <== actualIssuerTbsLength;

    // issuerTbsLength is the SHA-256-padded length, actualIssuerTbsLength the
    // raw DER length. SHA-256 padding adds 9..72 bytes; 128 is a safe upper
    // bound: actual <= padded <= actual + 128.
    component tbsLenLB = LessEqThan(13);
    tbsLenLB.in[0] <== actualIssuerTbsLength;
    tbsLenLB.in[1] <== issuerTbsLength;
    tbsLenLB.out === 1;

    component tbsLenUB = LessEqThan(14);
    tbsLenUB.in[0] <== issuerTbsLength;
    tbsLenUB.in[1] <== actualIssuerTbsLength + 128;
    tbsLenUB.out === 1;

    // LocateModulus and the pinned DER prefixes below assume a 2048-bit
    // subject key.
    assert(modulusBitsUser == 2048);
    var modulusBytes = modulusBitsUser \ 8;  // e.g. 2048/8 = 256

    // MOICA TBSes are always > 256 bytes, so the outer SEQUENCE header is
    // always the 4-byte form [0x30, 0x82, len_hi, len_lo]. Length bytes vary.
    issuerTbs[0] === 0x30;
    issuerTbs[1] === 0x82;

    // Bind the prover-supplied raw length to the length the TBS itself
    // declares, so AssertSliceInTBS bounds slices by the signed TBS rather
    // than by a value that may reach into the SHA-256 padding.
    issuerTbs[2] * 256 + issuerTbs[3] + 4 === actualIssuerTbsLength;

    // MOICA issues v3 certs only: pin the [0] EXPLICIT version block
    // [0xa0, 0x03, 0x02, 0x01, 0x02] at offset 4. The serial INTEGER tag is
    // then at offset 9 and its value at offset 11.
    var versionBytes[5] = [0xa0, 0x03, 0x02, 0x01, 0x02];
    for (var i = 0; i < 5; i++) {
        issuerTbs[4 + i] === versionBytes[i];
    }

    var serialValueOff = 11;

    // The serial lies in the first serialValueOff + maxSerialNumberLength
    // bytes, so only those are passed in: VerifySerialNumber's cost grows with
    // the number of bytes it can select from.
    var serialWindow = serialValueOff + maxSerialNumberLength;
    component serialCheck = VerifySerialNumber(
        serialWindow,
        maxSerialNumberLength,
        serialValueOff
    );
    for (var i = 0; i < serialWindow; i++) {
        serialCheck.cert[i] <== issuerTbs[i];
    }
    serialCheck.target <== serialNumber;

    // Validity: offset derived from the DER structure, no prover input.
    // Every read stays inside issuerTbs[0..256), which the pinned 0x30 0x82
    // outer header guarantees to be part of the signed TBS.
    component validity = VerifyValidity(maxSerialNumberLength);
    for (var i = 0; i < 256; i++) {
        validity.tbs[i] <== issuerTbs[i];
    }
    validity.currentTime <== currentTime;

    // Offset of the user modulus's INTEGER tag, derived by continuing the
    // structural walk past the subject Name. Not a prover input.
    component locate = LocateModulus();
    for (var i = 0; i < 512; i++) {
        locate.tbs[i] <== issuerTbs[i];
    }
    locate.subjectOffset <== validity.subjectOffset;
    locate.subjectHeader <== validity.subjectHeader;
    signal tbsModulusTagOffset <== locate.modulusTagOffset;
    AssertSliceInTBS()(tbsModulusTagOffset, 1, actualIssuerTbsLength);

    // keyUsage must be digitalSignature: rejects the card's encryption
    // certificate, whose key would otherwise give a second nullifier.
    component keyUsage = VerifyKeyUsage();
    for (var i = 0; i < 1024; i++) {
        keyUsage.tbs[i] <== issuerTbs[i];
    }
    keyUsage.modulusTagOffset <== tbsModulusTagOffset;
    // The 93 bytes VerifyKeyUsage reads must lie inside the signed TBS, not
    // in the SHA-256 padding after it.
    AssertSliceInTBS()(tbsModulusTagOffset + 261, 93, actualIssuerTbsLength);

    signal tbsModulusOffset <== tbsModulusTagOffset + 5;
    AssertSliceInTBS()(tbsModulusOffset, modulusBytes, actualIssuerTbsLength);

    // One shift brings the modulus INTEGER to index 0, pins its DER header
    // [0x02, 0x82, 0x01, 0x01, 0x00] (an unsigned 2048-bit modulus) and packs
    // the 256 modulus bytes. LocateModulus puts the tag at most at 493, so the
    // INTEGER ends inside the first 768 bytes.
    component extract = ExtractModulusShift(768, n, kUser, modulusBitsUser);
    for (var i = 0; i < 768; i++) {
        extract.in[i] <== issuerTbs[i];
    }
    extract.modulusTagOffset <== tbsModulusTagOffset;
    signal userRsaExtractedModulus[kUser];
    userRsaExtractedModulus <== extract.out;

    CertRSA256Verify(maxMessageLength, n, kIssuer)(
        issuerTbs,
        issuerTbsLength,
        issuerRsaModulus,
        issuerRsaSignature
    );

    SMTNonMembershipVerifier(smtDepth)(
        smtRoot,
        serialNumber,
        smtSiblings,
        smtOldKey,
        smtOldValue,
        smtIsOld0
    );

    // Hashed over kUser limbs so pkCommit byte-matches UserSigRSA256's output.
    component pkHash = ChunkedPoseidonP256(kUser + 1);
    for (var i = 0; i < kUser; i++) {
        pkHash.inputs[i] <== userRsaExtractedModulus[i];
    }
    pkHash.inputs[kUser] <== pkBlind;
    pkCommit <== pkHash.out;
}
