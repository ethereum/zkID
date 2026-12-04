pragma circom 2.2.3;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";
include "@zk-email/circuits/utils/array.circom";
include "@zk-email/circuits/utils/hash.circom";
include "@zk-email/circuits/lib/sha.circom";
include "@zk-email/circuits/lib/base64.circom";
include "../ecdsa/ecdsa.circom";
include "utils.circom";

template ES256(
    maxMessageLength
) {
    signal input message[maxMessageLength];
    signal input messageLength; 

    signal input sig_r;
    signal input sig_s_inverse;
    signal input pubKeyX;
    signal input pubKeyY;

    signal sha[256];

    // Assert message length fits in ceil(log2(maxMessageLength + 1)) bits, so maxMessageLength itself is allowed
    component n2bMessageLength = Num2Bits(log2Ceil(maxMessageLength + 1));
    n2bMessageLength.in <== messageLength;

    // Assert message data after messageLength are zeros
    AssertZeroPadding(maxMessageLength)(message, messageLength);

    // Calculate SHA256 hash of the message
    sha <== Sha256Bytes(maxMessageLength)(message, messageLength);

    // Reduce message hash modulo scalar field order q
    component message_hash_mod_q = HashModScalarField();
    message_hash_mod_q.hash <== sha;

    // Verify the signature
    component ecdsa = ECDSA();
    ecdsa.s_inverse <== sig_s_inverse;
    ecdsa.r <== sig_r;
    ecdsa.m <== message_hash_mod_q.out;
    ecdsa.pubKeyX <== pubKeyX;
    ecdsa.pubKeyY <== pubKeyY;
}
