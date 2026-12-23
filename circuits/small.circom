pragma circom 2.0.0;

include "./mlp_inference.circom";

// Small-tier MLP: 4 -> 8 -> 4 -> 2 (86 parameters, 12 hidden ReLUs)
component main {public [c_theta, c_x, c_y, task_id, nonce]} = MLPInference3Layer(4, 8, 4, 2);
