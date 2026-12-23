pragma circom 2.0.0;

include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/poseidon.circom";

/*
 * Untrusted witness-generation helpers ONLY (invoked via `<--`).
 * Finite-field elements in F_p have no intrinsic signed ordering; arithmetic
 * soundness relies exclusively on the R1CS equality and Num2Bits range
 * constraints in RescaleFloored8* and BoundedReLU24, NOT on these helpers.
 */
function signedFloorQuot256(acc) {
    var abs_a;
    if (acc >= 0) {
        return acc >> 8;
    }
    abs_a = 0 - acc;
    if ((abs_a & 255) == 0) {
        return 0 - (abs_a >> 8);
    }
    return 0 - ((abs_a >> 8) + 1);
}

function signedFloorRem256(acc) {
    var abs_a;
    if (acc >= 0) {
        return acc & 255;
    }
    abs_a = 0 - acc;
    if ((abs_a & 255) == 0) {
        return 0;
    }
    return 256 - (abs_a & 255);
}

function signedReLUPos(z) {
    if (z >= 0) {
        return z;
    }
    return 0;
}

function signedReLUNeg(z) {
    if (z >= 0) {
        return 0;
    }
    return 0 - z;
}

/*
 * Exact floored rescaling by S = 256 (s = 8) for hidden layers (where
 * BoundedReLU24 immediately enforces |z| < 2^24).
 */
template RescaleFloored8Hidden() {
    signal input acc;
    signal output z;
    signal output rem;

    z <-- signedFloorQuot256(acc);
    rem <-- signedFloorRem256(acc);

    acc === z * 256 + rem;

    component remBits = Num2Bits(8);
    remBits.in <== rem;
}

/*
 * Exact floored rescaling by S = 256 (s = 8) for linear output layers:
 * also enforces -2^24 <= z < 2^24 via Num2Bits(25) on (z + 2^24).
 */
template RescaleFloored8Output() {
    signal input acc;
    signal output z;
    signal output rem;

    z <-- signedFloorQuot256(acc);
    rem <-- signedFloorRem256(acc);

    acc === z * 256 + rem;

    component remBits = Num2Bits(8);
    remBits.in <== rem;

    component zRange = Num2Bits(25);
    zRange.in <== z + 16777216;
}

/*
 * Sound bounded ReLU over F_p (Section V-D of access.tex):
 *   z === r - q,   r * q === 0,   0 <= r, q < 2^24,   out <== r.
 */
template BoundedReLU24() {
    signal input z;
    signal output out;
    signal output r;
    signal output q;

    r <-- signedReLUPos(z);
    q <-- signedReLUNeg(z);

    z === r - q;
    r * q === 0;

    component rBits = Num2Bits(24);
    rBits.in <== r;

    component qBits = Num2Bits(24);
    qBits.in <== q;

    out <== r;
}

/*
 * Pack N signed 16-bit field elements into ceil(N / 8) BN254 field elements.
 * Each input is biased by +32768 and checked via Num2Bits(16) so negative values
 * cannot overflow across 16-bit slots or forge packing collisions.
 */
template PackSigned16(N) {
    var NUM_PACKED = (N + 7) \ 8;
    signal input in[N];
    signal output packed[NUM_PACKED];

    component bits[N];
    signal shifted[N];

    for (var i = 0; i < N; i++) {
        shifted[i] <== in[i] + 32768;
        bits[i] = Num2Bits(16);
        bits[i].in <== shifted[i];
    }

    for (var g = 0; g < NUM_PACKED; g++) {
        var acc = 0;
        var shift = 1;
        var base = g * 8;
        for (var slot = 0; slot < 8; slot++) {
            var idx = base + slot;
            if (idx < N) {
                acc += shifted[idx] * shift;
            }
            shift = shift * 65536;
        }
        packed[g] <== acc;
    }
}

/*
 * Domain-separated chained Poseidon commitment over:
 *   stream = [tag, elem_0, ..., elem_{K-1}, rho]
 * Works for arbitrary K (<=14 single Poseidon call; >14 chained 15-elem blocks)
 * within circomlib's Poseidon(n <= 16) limit.
 */
template PoseidonCommitPacked(K, TAG) {
    var M = K + 2;
    var HEAD_LEN = M <= 16 ? M : 16;
    var NUM_REST = M > 16 ? (M - 16) : 0;
    var FULL_BLOCKS = NUM_REST \ 15;
    var TAIL = NUM_REST % 15;
    var NUM_STATES = 1 + FULL_BLOCKS + (TAIL > 0 ? 1 : 0);

    signal input elems[K];
    signal input rho;
    signal output commitment;

    signal stream[M];
    signal states[NUM_STATES];

    stream[0] <== TAG;
    for (var i = 0; i < K; i++) {
        stream[i + 1] <== elems[i];
    }
    stream[M - 1] <== rho;

    component head = Poseidon(HEAD_LEN);
    for (var i = 0; i < HEAD_LEN; i++) {
        head.inputs[i] <== stream[i];
    }
    states[0] <== head.out;

    if (FULL_BLOCKS > 0) {
        component chain[FULL_BLOCKS];
        for (var b = 0; b < FULL_BLOCKS; b++) {
            chain[b] = Poseidon(16);
            chain[b].inputs[0] <== states[b];
            for (var j = 0; j < 15; j++) {
                chain[b].inputs[j + 1] <== stream[16 + b * 15 + j];
            }
            states[b + 1] <== chain[b].out;
        }
    }

    if (TAIL > 0) {
        component tailHash = Poseidon(1 + TAIL);
        tailHash.inputs[0] <== states[FULL_BLOCKS];
        for (var j = 0; j < TAIL; j++) {
            tailHash.inputs[j + 1] <== stream[16 + FULL_BLOCKS * 15 + j];
        }
        states[NUM_STATES - 1] <== tailHash.out;
    }

    commitment <== states[NUM_STATES - 1];
}

/*
 * Fully-connected hidden layer with exact s=8 floored rescaling + BoundedReLU24.
 */
template DenseLayerReLU(IN_DIM, OUT_DIM) {
    signal input x[IN_DIM];
    signal input w[OUT_DIM][IN_DIM];
    signal input b[OUT_DIM];
    signal output y[OUT_DIM];

    signal prod[OUT_DIM][IN_DIM];
    component rescale[OUT_DIM];
    component relu[OUT_DIM];

    for (var i = 0; i < OUT_DIM; i++) {
        var acc = b[i] * 256;
        for (var j = 0; j < IN_DIM; j++) {
            prod[i][j] <== w[i][j] * x[j];
            acc += prod[i][j];
        }

        rescale[i] = RescaleFloored8Hidden();
        rescale[i].acc <== acc;

        relu[i] = BoundedReLU24();
        relu[i].z <== rescale[i].z;
        y[i] <== relu[i].out;
    }
}

/*
 * Fully-connected linear output layer with exact s=8 floored rescaling + signed range check.
 */
template DenseLayerLinear(IN_DIM, OUT_DIM) {
    signal input x[IN_DIM];
    signal input w[OUT_DIM][IN_DIM];
    signal input b[OUT_DIM];
    signal output y[OUT_DIM];

    signal prod[OUT_DIM][IN_DIM];
    component rescale[OUT_DIM];

    for (var i = 0; i < OUT_DIM; i++) {
        var acc = b[i] * 256;
        for (var j = 0; j < IN_DIM; j++) {
            prod[i][j] <== w[i][j] * x[j];
            acc += prod[i][j];
        }

        rescale[i] = RescaleFloored8Output();
        rescale[i].acc <== acc;
        y[i] <== rescale[i].z;
    }
}

/*
 * Three-layer quantized MLP inference + packed Poseidon commitments (c_theta, c_x, c_y)
 * + public task_id and nonce binding.
 */
template MLPInference3Layer(N0, N1, N2, N3) {
    // Public statement
    signal input c_theta;
    signal input c_x;
    signal input c_y;
    signal input task_id;
    signal input nonce;

    // Private witness
    signal input x[N0];
    signal input w1[N1][N0];
    signal input b1[N1];
    signal input w2[N2][N1];
    signal input b2[N2];
    signal input w3[N3][N2];
    signal input b3[N3];
    signal input rho_theta;
    signal input rho_x;
    signal input rho_y;

    // Layer 1 (ReLU)
    component l1 = DenseLayerReLU(N0, N1);
    for (var j = 0; j < N0; j++) {
        l1.x[j] <== x[j];
    }
    for (var i = 0; i < N1; i++) {
        l1.b[i] <== b1[i];
        for (var j = 0; j < N0; j++) {
            l1.w[i][j] <== w1[i][j];
        }
    }

    // Layer 2 (ReLU)
    component l2 = DenseLayerReLU(N1, N2);
    for (var j = 0; j < N1; j++) {
        l2.x[j] <== l1.y[j];
    }
    for (var i = 0; i < N2; i++) {
        l2.b[i] <== b2[i];
        for (var j = 0; j < N1; j++) {
            l2.w[i][j] <== w2[i][j];
        }
    }

    // Layer 3 (Linear output)
    component l3 = DenseLayerLinear(N2, N3);
    for (var j = 0; j < N2; j++) {
        l3.x[j] <== l2.y[j];
    }
    for (var i = 0; i < N3; i++) {
        l3.b[i] <== b3[i];
        for (var j = 0; j < N2; j++) {
            l3.w[i][j] <== w3[i][j];
        }
    }

    // Flatten and pack parameters (theta)
    var TOTAL_PARAMS = (N0 * N1 + N1) + (N1 * N2 + N2) + (N2 * N3 + N3);
    var PACKED_THETA = (TOTAL_PARAMS + 7) \ 8;
    var PACKED_X = (N0 + 7) \ 8;
    var PACKED_Y = (N3 + 7) \ 8;

    component packTheta = PackSigned16(TOTAL_PARAMS);
    var idx = 0;
    for (var i = 0; i < N1; i++) {
        for (var j = 0; j < N0; j++) {
            packTheta.in[idx] <== w1[i][j];
            idx++;
        }
    }
    for (var i = 0; i < N1; i++) {
        packTheta.in[idx] <== b1[i];
        idx++;
    }
    for (var i = 0; i < N2; i++) {
        for (var j = 0; j < N1; j++) {
            packTheta.in[idx] <== w2[i][j];
            idx++;
        }
    }
    for (var i = 0; i < N2; i++) {
        packTheta.in[idx] <== b2[i];
        idx++;
    }
    for (var i = 0; i < N3; i++) {
        for (var j = 0; j < N2; j++) {
            packTheta.in[idx] <== w3[i][j];
            idx++;
        }
    }
    for (var i = 0; i < N3; i++) {
        packTheta.in[idx] <== b3[i];
        idx++;
    }

    component packX = PackSigned16(N0);
    for (var j = 0; j < N0; j++) {
        packX.in[j] <== x[j];
    }

    component packY = PackSigned16(N3);
    for (var i = 0; i < N3; i++) {
        packY.in[i] <== l3.y[i];
    }

    // Domain-separated Poseidon commitments (TAGS: 1=model, 2=input, 3=output)
    component commitTheta = PoseidonCommitPacked(PACKED_THETA, 1);
    for (var k = 0; k < PACKED_THETA; k++) {
        commitTheta.elems[k] <== packTheta.packed[k];
    }
    commitTheta.rho <== rho_theta;
    commitTheta.commitment === c_theta;

    component commitX = PoseidonCommitPacked(PACKED_X, 2);
    for (var k = 0; k < PACKED_X; k++) {
        commitX.elems[k] <== packX.packed[k];
    }
    commitX.rho <== rho_x;
    commitX.commitment === c_x;

    component commitY = PoseidonCommitPacked(PACKED_Y, 3);
    for (var k = 0; k < PACKED_Y; k++) {
        commitY.elems[k] <== packY.packed[k];
    }
    commitY.rho <== rho_y;
    commitY.commitment === c_y;

    // Non-linear binding so task_id and nonce retain non-zero Groth16 IC terms
    signal task_id_sq;
    signal nonce_sq;
    task_id_sq <== task_id * task_id;
    nonce_sq <== nonce * nonce;
}
