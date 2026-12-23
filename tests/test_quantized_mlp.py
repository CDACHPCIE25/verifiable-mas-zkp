"""Unit tests for the quantized fixed-point MLP reference and Circom witness inputs."""

from __future__ import annotations

import os
import sys
import unittest
import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from python_ref.quantized_mlp import (
    BN254_SCALAR_PRIME,
    SCALE,
    TIER_DIMS,
    bounded_relu,
    build_synthetic_tier_weights,
    dequantize_array,
    exact_floored_rescale,
    export_circom_private_inputs,
    flatten_mlp_params,
    forward_fixed_point,
    forward_float32,
    pack_signed_16bit_words,
    quantize_array,
    quantize_mlp_params,
    to_bn254_field,
    unpack_signed_16bit_words,
)


class TestQuantizedMLP(unittest.TestCase):
    def test_tier_parameter_and_relu_counts(self) -> None:
        expected = {
            "small": (86, 12, 11),
            "medium": (484, 32, 61),
            "large": (1864, 64, 233),
        }
        for tier, (exp_params, exp_relus, exp_packed) in expected.items():
            dims, wf, bf = build_synthetic_tier_weights(tier, seed=7)
            qw, qb = quantize_mlp_params(wf, bf)
            flat = flatten_mlp_params(qw, qb, dims)
            packed = pack_signed_16bit_words(flat)
            self.assertEqual(len(flat), exp_params)
            self.assertEqual(sum(dims[1:-1]), exp_relus)
            self.assertEqual(len(packed), exp_packed)

    def test_floored_rescaling_negative_values(self) -> None:
        cases = [
            (0, 0, 0),
            (256, 1, 0),
            (513, 2, 1),
            (-1, -1, 255),
            (-255, -1, 1),
            (-256, -1, 0),
            (-257, -2, 255),
        ]
        for acc, exp_z, exp_rem in cases:
            z, rem = exact_floored_rescale(acc)
            self.assertEqual((z, rem), (exp_z, exp_rem))
            self.assertEqual(
                to_bn254_field(acc),
                (to_bn254_field(z) * SCALE + rem) % BN254_SCALAR_PRIME,
            )

    def test_bounded_relu(self) -> None:
        out_pos, r_pos, q_pos = bounded_relu(42)
        self.assertEqual((out_pos, r_pos, q_pos), (42, 42, 0))
        out_neg, r_neg, q_neg = bounded_relu(-99)
        self.assertEqual((out_neg, r_neg, q_neg), (0, 0, 99))
        out_zero, r_zero, q_zero = bounded_relu(0)
        self.assertEqual((out_zero, r_zero, q_zero), (0, 0, 0))

    def test_pack_unpack_roundtrip_extremes(self) -> None:
        values = [-32768, -1, 0, 1, 255, -256, 12345, -12345, 32767, -100, 42]
        packed = pack_signed_16bit_words(values, group_size=8)
        self.assertEqual(len(packed), 2)
        for elem in packed:
            self.assertLess(elem, 1 << 128)
            self.assertLess(elem, BN254_SCALAR_PRIME)
        self.assertEqual(unpack_signed_16bit_words(packed, len(values)), values)

    def test_all_tiers_float_vs_fixed_point_parity(self) -> None:
        for tier in ("small", "medium", "large"):
            dims, wf, bf = build_synthetic_tier_weights(tier, seed=123)
            qw, qb = quantize_mlp_params(wf, bf)

            rng = np.random.default_rng(99)
            max_abs_err = 0.0
            for _ in range(15):
                x_f = rng.uniform(-1.5, 1.5, size=(dims[0],)).astype(np.float32)
                x_q = quantize_array(x_f)
                y_f = forward_float32(x_f, wf, bf)
                trace = forward_fixed_point(x_q, qw, qb, dims)
                y_q_deq = dequantize_array(trace.output)
                err = float(np.max(np.abs(y_f - y_q_deq)))
                max_abs_err = max(max_abs_err, err)

            # With s=8 (step 1/256 ~ 0.0039), quantized outputs stay close to float32
            self.assertLess(max_abs_err, 0.15, msg=f"Tier {tier} error {max_abs_err}")

    def test_export_circom_witness_schema(self) -> None:
        dims, wf, bf = build_synthetic_tier_weights("small", seed=11)
        qw, qb = quantize_mlp_params(wf, bf)
        x_q = quantize_array(np.array([0.5, -1.25, 0.75, -0.25], dtype=np.float32))
        payload = export_circom_private_inputs(
            x=x_q,
            weights=qw,
            biases=qb,
            dims=dims,
            rho_theta=101,
            rho_x=202,
            rho_y=303,
            task_id=1001,
            nonce=77,
        )
        signals = payload["circuit_signals"]
        self.assertEqual(len(signals["x"]), 4)
        self.assertEqual(len(signals["w1"]), 8)
        self.assertEqual(len(signals["w1"][0]), 4)
        self.assertEqual(len(signals["w2"]), 4)
        self.assertEqual(len(signals["w3"]), 2)
        self.assertEqual(payload["theta_raw_count"], 86)


if __name__ == "__main__":
    unittest.main()
