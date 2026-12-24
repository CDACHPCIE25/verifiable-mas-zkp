"""Evaluate float32 vs fixed-point (s=8) quantization accuracy on Iris and synthetic tiers."""

from __future__ import annotations

import json
import os
import sys
import time
import numpy as np
from sklearn.datasets import load_iris
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)

from python_ref.quantized_mlp import (
    TIER_DIMS,
    build_synthetic_tier_weights,
    dequantize_array,
    forward_fixed_point,
    forward_float32,
    quantize_array,
    quantize_mlp_params,
)


def evaluate_iris_small() -> dict:
    """Train a genuine 4->8->4->2 binary Iris MLP (Setosa vs non-Setosa) and compare float32 vs fixed-point."""
    iris = load_iris()
    X = iris.data.astype(np.float32)
    y = (iris.target != 0).astype(np.int64)  # 0 = Setosa, 1 = Versicolor/Virginica

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.30, random_state=42, stratify=y
    )
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train).astype(np.float32)
    X_test_s = scaler.transform(X_test).astype(np.float32)

    clf = MLPClassifier(
        hidden_layer_sizes=(8, 4),
        activation="relu",
        max_iter=2500,
        random_state=42,
    )
    clf.fit(X_train_s, y_train)

    # Extract 3-layer weights: 4->8, 8->4, 4->2 (for 2-class logits via [0, logit] or 2 outputs)
    # MLPClassifier has 1 output logit for binary classification; construct 2-logit head [-w, +w]
    w0 = clf.coefs_[0].T.astype(np.float32)
    b0 = clf.intercepts_[0].astype(np.float32)
    w1 = clf.coefs_[1].T.astype(np.float32)
    b1 = clf.intercepts_[1].astype(np.float32)
    w_out_1d = clf.coefs_[2].T.astype(np.float32)  # shape (1, 4)
    b_out_1d = clf.intercepts_[2].astype(np.float32)  # shape (1,)
    w2 = np.vstack([-w_out_1d, w_out_1d]).astype(np.float32)
    b2 = np.array([-b_out_1d[0], b_out_1d[0]], dtype=np.float32)

    wf = [w0, w1, w2]
    bf = [b0, b1, b2]
    dims = TIER_DIMS["small"]
    qw, qb = quantize_mlp_params(wf, bf)

    float_correct = 0
    quant_correct = 0
    agreement = 0
    abs_errors = []
    margins_f = []
    margins_q = []

    for x_row, label in zip(X_test_s, y_test):
        x_q = quantize_array(x_row)
        y_f = forward_float32(x_row, wf, bf)
        tr = forward_fixed_point(x_q, qw, qb, dims)
        y_q = dequantize_array(tr.output)

        sf = np.sort(y_f)
        sq = np.sort(y_q)
        margins_f.append(float(sf[-1] - sf[-2]))
        margins_q.append(float(sq[-1] - sq[-2]))

        pred_f = int(np.argmax(y_f))
        pred_q = int(np.argmax(y_q))
        if pred_f == int(label):
            float_correct += 1
        if pred_q == int(label):
            quant_correct += 1
        if pred_f == pred_q:
            agreement += 1
        abs_errors.append(float(np.max(np.abs(y_f - y_q))))

    n_test = len(y_test)
    return {
        "dataset": "sklearn.datasets.load_iris (binary: Setosa vs non-Setosa; linearly separable sanity check)",
        "split": "stratified 70/30 train/test split (105 train, 45 test)",
        "randomSeed": 42,
        "preprocessing": "StandardScaler fit on training split only",
        "classifier": "sklearn MLPClassifier(hidden_layer_sizes=(8,4), activation='relu', max_iter=2500, random_state=42)",
        "outputHeadMapping": "2-logit head [-w_out, +w_out] from binary single-logit output",
        "dims": dims,
        "testSamples": n_test,
        "float32Accuracy": round(float_correct / n_test, 4),
        "fixedPointAccuracy": round(quant_correct / n_test, 4),
        "predictionAgreement": round(agreement / n_test, 4),
        "meanMaxAbsError": round(float(np.mean(abs_errors)), 6),
        "maxAbsError": round(float(np.max(abs_errors)), 6),
        "meanLogitMarginFloat32": round(float(np.mean(margins_f)), 4),
        "minLogitMarginFloat32": round(float(np.min(margins_f)), 4),
        "meanLogitMarginFixedPoint": round(float(np.mean(margins_q)), 4),
        "minLogitMarginFixedPoint": round(float(np.min(margins_q)), 4),
    }


def evaluate_plaintext_baseline(n_trials: int = 100) -> dict:
    """Measure unproved plaintext float32 and fixed-point inference latency (10 warmups + N=100 trials)."""
    rng = np.random.default_rng(1234)
    out = {}
    for tier, dims in TIER_DIMS.items():
        _, wf, bf = build_synthetic_tier_weights(tier, seed=42)
        qw, qb = quantize_mlp_params(wf, bf)
        inputs_f = [rng.uniform(-1.5, 1.5, size=(dims[0],)).astype(np.float32) for _ in range(n_trials)]
        inputs_q = [quantize_array(xf) for xf in inputs_f]

        for i in range(10):
            forward_float32(inputs_f[i % n_trials], wf, bf)
            forward_fixed_point(inputs_q[i % n_trials], qw, qb, dims)

        f32_ms = []
        fp_ms = []
        for xf, xq in zip(inputs_f, inputs_q):
            t0 = time.perf_counter()
            forward_float32(xf, wf, bf)
            f32_ms.append((time.perf_counter() - t0) * 1000.0)

            t1 = time.perf_counter()
            forward_fixed_point(xq, qw, qb, dims)
            fp_ms.append((time.perf_counter() - t1) * 1000.0)

        out[tier] = {
            "dims": dims,
            "trials": n_trials,
            "float32MedianMs": round(float(np.percentile(f32_ms, 50)), 4),
            "float32IqrMs": round(float(np.percentile(f32_ms, 75) - np.percentile(f32_ms, 25)), 4),
            "float32P95Ms": round(float(np.percentile(f32_ms, 95)), 4),
            "fixedPointMedianMs": round(float(np.percentile(fp_ms, 50)), 4),
            "fixedPointIqrMs": round(float(np.percentile(fp_ms, 75) - np.percentile(fp_ms, 25)), 4),
            "fixedPointP95Ms": round(float(np.percentile(fp_ms, 95)), 4),
        }
    return out


def evaluate_synthetic_tiers(n_samples: int = 100) -> dict:
    rng = np.random.default_rng(2026)
    out = {}
    for tier, dims in TIER_DIMS.items():
        _, wf, bf = build_synthetic_tier_weights(tier, seed=42)
        qw, qb = quantize_mlp_params(wf, bf)
        max_errs = []
        margins_f = []
        margins_q = []
        arg_agree = 0
        for _ in range(n_samples):
            x_f = rng.uniform(-1.5, 1.5, size=(dims[0],)).astype(np.float32)
            x_q = quantize_array(x_f)
            y_f = forward_float32(x_f, wf, bf)
            tr = forward_fixed_point(x_q, qw, qb, dims)
            y_q = dequantize_array(tr.output)
            max_errs.append(float(np.max(np.abs(y_f - y_q))))
            sf = np.sort(y_f)
            sq = np.sort(y_q)
            margins_f.append(float(sf[-1] - sf[-2]))
            margins_q.append(float(sq[-1] - sq[-2]))
            if int(np.argmax(y_f)) == int(np.argmax(y_q)):
                arg_agree += 1
        out[tier] = {
            "dims": dims,
            "samples": n_samples,
            "argmaxAgreement": round(arg_agree / n_samples, 4),
            "meanMaxAbsError": round(float(np.mean(max_errs)), 6),
            "p95MaxAbsError": round(float(np.percentile(max_errs, 95)), 6),
            "worstMaxAbsError": round(float(np.max(max_errs)), 6),
            "meanLogitMarginFloat32": round(float(np.mean(margins_f)), 4),
            "medianLogitMarginFloat32": round(float(np.median(margins_f)), 4),
            "minLogitMarginFloat32": round(float(np.min(margins_f)), 4),
            "meanLogitMarginFixedPoint": round(float(np.mean(margins_q)), 4),
            "minLogitMarginFixedPoint": round(float(np.min(margins_q)), 4),
        }
    return out


def main() -> None:
    report = {
        "scaleExponent": 8,
        "scaleFactor": 256,
        "roundingRule": "round-half-to-even (numpy.rint) for quantization; exact floored division by 256 in forward pass",
        "syntheticDistribution": "weights: seed=42; inputs: Uniform(-1.5, 1.5), seed=2026",
        "irisSmallEvaluation": evaluate_iris_small(),
        "syntheticTierParity": evaluate_synthetic_tiers(100),
        "plaintextInferenceBaseline": evaluate_plaintext_baseline(100),
    }
    out_path = os.path.join(REPO_ROOT, "benchmarks", "quantization_eval.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
