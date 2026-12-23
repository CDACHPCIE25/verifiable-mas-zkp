pragma circom 2.0.0;

include "./mlp_inference.circom";

/*
 * Ablation helper: range-checks every signed 16-bit value (+32768 + Num2Bits(16))
 * identical to PackSigned16, but emits 1 field element per value (no 8-per-element packing).
 */
template CheckSigned16Unpacked(N) {
    signal input in[N];
    signal output out[N];

    component bits[N];
    signal shifted[N];

    for (var i = 0; i < N; i++) {
        shifted[i] <== in[i] + 32768;
        bits[i] = Num2Bits(16);
        bits[i].in <== shifted[i];
        out[i] <== shifted[i];
    }
}

/*
 * Unpacked Small-tier MLP (4 -> 8 -> 4 -> 2, 86 parameters) strictly for isolating
 * the constraint-count and proving-time impact of 8-value Poseidon packing.
 */
template MLPInference3LayerUnpacked(N0, N1, N2, N3) {
    signal input c_theta;
    signal input c_x;
    signal input c_y;
    signal input task_id;
    signal input nonce;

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

    component l1 = DenseLayerReLU(N0, N1);
    for (var j = 0; j < N0; j++) l1.x[j] <== x[j];
    for (var i = 0; i < N1; i++) {
        l1.b[i] <== b1[i];
        for (var j = 0; j < N0; j++) l1.w[i][j] <== w1[i][j];
    }

    component l2 = DenseLayerReLU(N1, N2);
    for (var j = 0; j < N1; j++) l2.x[j] <== l1.y[j];
    for (var i = 0; i < N2; i++) {
        l2.b[i] <== b2[i];
        for (var j = 0; j < N1; j++) l2.w[i][j] <== w2[i][j];
    }

    component l3 = DenseLayerLinear(N2, N3);
    for (var j = 0; j < N2; j++) l3.x[j] <== l2.y[j];
    for (var i = 0; i < N3; i++) {
        l3.b[i] <== b3[i];
        for (var j = 0; j < N2; j++) l3.w[i][j] <== w3[i][j];
    }

    var TOTAL_PARAMS = (N0 * N1 + N1) + (N1 * N2 + N2) + (N2 * N3 + N3);
    component chkTheta = CheckSigned16Unpacked(TOTAL_PARAMS);
    var idx = 0;
    for (var i = 0; i < N1; i++) {
        for (var j = 0; j < N0; j++) { chkTheta.in[idx] <== w1[i][j]; idx++; }
    }
    for (var i = 0; i < N1; i++) { chkTheta.in[idx] <== b1[i]; idx++; }
    for (var i = 0; i < N2; i++) {
        for (var j = 0; j < N1; j++) { chkTheta.in[idx] <== w2[i][j]; idx++; }
    }
    for (var i = 0; i < N2; i++) { chkTheta.in[idx] <== b2[i]; idx++; }
    for (var i = 0; i < N3; i++) {
        for (var j = 0; j < N2; j++) { chkTheta.in[idx] <== w3[i][j]; idx++; }
    }
    for (var i = 0; i < N3; i++) { chkTheta.in[idx] <== b3[i]; idx++; }

    component chkX = CheckSigned16Unpacked(N0);
    for (var j = 0; j < N0; j++) chkX.in[j] <== x[j];

    component chkY = CheckSigned16Unpacked(N3);
    for (var i = 0; i < N3; i++) chkY.in[i] <== l3.y[i];

    component commitTheta = PoseidonCommitPacked(TOTAL_PARAMS, 1);
    for (var k = 0; k < TOTAL_PARAMS; k++) commitTheta.elems[k] <== chkTheta.out[k];
    commitTheta.rho <== rho_theta;
    commitTheta.commitment === c_theta;

    component commitX = PoseidonCommitPacked(N0, 2);
    for (var k = 0; k < N0; k++) commitX.elems[k] <== chkX.out[k];
    commitX.rho <== rho_x;
    commitX.commitment === c_x;

    component commitY = PoseidonCommitPacked(N3, 3);
    for (var k = 0; k < N3; k++) commitY.elems[k] <== chkY.out[k];
    commitY.rho <== rho_y;
    commitY.commitment === c_y;

    signal task_id_sq;
    signal nonce_sq;
    task_id_sq <== task_id * task_id;
    nonce_sq <== nonce * nonce;
}

component main {public [c_theta, c_x, c_y, task_id, nonce]} = MLPInference3LayerUnpacked(4, 8, 4, 2);
