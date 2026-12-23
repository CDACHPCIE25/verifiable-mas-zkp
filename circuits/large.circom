pragma circom 2.0.0;

include "./mlp_inference.circom";

// Large-tier MLP: 16 -> 32 -> 32 -> 8 (1,864 parameters, 64 hidden ReLUs)
component main {public [c_theta, c_x, c_y, task_id, nonce]} = MLPInference3Layer(16, 32, 32, 8);
