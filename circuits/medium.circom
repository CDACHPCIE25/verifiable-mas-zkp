pragma circom 2.0.0;

include "./mlp_inference.circom";

// Medium-tier MLP: 8 -> 16 -> 16 -> 4 (484 parameters, 32 hidden ReLUs)
component main {public [c_theta, c_x, c_y, task_id, nonce]} = MLPInference3Layer(8, 16, 16, 4);
