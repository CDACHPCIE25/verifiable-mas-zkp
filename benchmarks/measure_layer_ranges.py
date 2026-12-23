"""Measure exact per-layer quantized weight, bias, input/activation, accumulator, and quotient maxima."""

from __future__ import annotations

import json
import os
import sys
import numpy as np

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)

from python_ref.quantized_mlp import (
    RELU_BOUND,
    TIER_DIMS,
    build_synthetic_tier_weights,
    forward_fixed_point,
    quantize_array,
    quantize_mlp_params,
)


def measure_tier(tier: str, n_samples: int = 100) -> dict:
    dims, wf, bf = build_synthetic_tier_weights(tier, seed=42)
    qw, qb = quantize_mlp_params(wf, bf)
    rng = np.random.default_rng(2026)

    num_layers = len(dims) - 1
    max_in = [0] * num_layers
    max_acc = [0] * num_layers
    max_z = [0] * num_layers
    max_out = [0] * num_layers

    # Include the canonical witness seed input (seed+100) as well as all 100 synthetic samples
    rng_seed = np.random.default_rng(42 + 100)
    samples = [rng_seed.uniform(-1.5, 1.5, size=(dims[0],)).astype(np.float32)]
    for _ in range(n_samples):
        samples.append(rng.uniform(-1.5, 1.5, size=(dims[0],)).astype(np.float32))

    for xf in samples:
        xq = quantize_array(xf)
        tr = forward_fixed_point(xq, qw, qb, dims)
        prev = xq
        for li in range(num_layers):
            lt = tr.layers[li]
            max_in[li] = max(max_in[li], max(abs(int(v)) for v in prev))
            max_acc[li] = max(max_acc[li], max(abs(int(v)) for v in lt.accumulators))
            max_z[li] = max(max_z[li], max(abs(int(v)) for v in lt.rescaled))
            max_out[li] = max(max_out[li], max(abs(int(v)) for v in lt.outputs))
            prev = lt.outputs

    layers_out = []
    for li in range(num_layers):
        max_w = max(abs(int(v)) for row in qw[li] for v in row)
        max_b = max(abs(int(v)) for v in qb[li])
        layers_out.append(
            {
                "layer": li + 1,
                "dims": f"{dims[li]}->{dims[li + 1]}",
                "maxAbsW": max_w,
                "maxAbsB": max_b,
                "maxAbsInputOrAct": max_in[li],
                "maxAbsAcc": max_acc[li],
                "maxAbsZ": max_z[li],
                "maxAbsOut": max_out[li],
                "zLimit": RELU_BOUND,
                "zHeadroomPct": round((1.0 - max_z[li] / RELU_BOUND) * 100.0, 2),
                "note": "Observed over fixed model (seed=42) and 101 inputs (witness seed + 100 Uniform(-1.5,1.5), seed=2026)",
            }
        )
    return {"tier": tier, "dims": dims, "samplesEvaluated": len(samples), "layers": layers_out}


def main() -> None:
    out = {
        "scaleExponent": 8,
        "scaleFactor": 256,
        "reluBound": RELU_BOUND,
        "tiers": {t: measure_tier(t, 100) for t in TIER_DIMS},
    }
    out_path = os.path.join(REPO_ROOT, "benchmarks", "layer_ranges.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
