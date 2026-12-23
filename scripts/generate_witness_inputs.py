"""Generate fixed-point witness seed JSON for a named MLP tier (small, medium, large)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from python_ref.quantized_mlp import (
    TIER_DIMS,
    build_synthetic_tier_weights,
    dequantize_array,
    export_circom_private_inputs,
    forward_fixed_point,
    forward_float32,
    quantize_array,
    quantize_mlp_params,
)


def generate_for_tier(tier: str, seed: int = 42, task_id: int = 1001, nonce: int = 1) -> str:
    dims, wf, bf = build_synthetic_tier_weights(tier, seed=seed)
    qw, qb = quantize_mlp_params(wf, bf)

    rng = np.random.default_rng(seed + 100)
    x_float = rng.uniform(-1.5, 1.5, size=(dims[0],)).astype(np.float32)
    x_q = quantize_array(x_float)

    y_float = forward_float32(x_float, wf, bf)
    trace = forward_fixed_point(x_q, qw, qb, dims)
    y_deq = dequantize_array(trace.output)
    max_err = float(np.max(np.abs(y_float - y_deq)))

    payload = export_circom_private_inputs(
        x=x_q,
        weights=qw,
        biases=qb,
        dims=dims,
        rho_theta=9876543210123456789 + seed,
        rho_x=1112223334445556667 + seed,
        rho_y=7776665554443332221 + seed,
        task_id=task_id,
        nonce=nonce,
    )
    payload["float32_output"] = [float(v) for v in y_float.tolist()]
    payload["quantized_dequant_output"] = [float(v) for v in y_deq.tolist()]
    payload["max_abs_quant_error"] = max_err

    out_dir = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "build", tier)
    )
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "witness_seed.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print(f"Tier: {tier} {dims} | params={payload['theta_raw_count']} | max_abs_err={max_err:.6f}")
    print(f"Wrote witness seed to: {out_path}")
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate witness seed JSON for an MLP tier.")
    parser.add_argument(
        "--tier",
        choices=[*TIER_DIMS.keys(), "all"],
        default="small",
        help="Target tier or 'all'",
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    tiers = list(TIER_DIMS.keys()) if args.tier == "all" else [args.tier]
    for tier in tiers:
        generate_for_tier(tier, seed=args.seed)


if __name__ == "__main__":
    main()
