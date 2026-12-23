"""Reference quantized MLP arithmetic matching the Circom BN254 circuit."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Sequence, Tuple
import math
import numpy as np

# BN254 scalar field prime (alt_bn128 / bn128 scalar field r)
BN254_SCALAR_PRIME = (
    21888242871839275222246405745257275088548364400416034343698204186575808495617
)

SCALE_EXP = 8
SCALE = 1 << SCALE_EXP  # 256
INT16_MIN = -32768
INT16_MAX = 32767
INT16_OFFSET = 32768
RELU_BOUND = 1 << 24  # 16,777,216

TAG_MODEL = 1
TAG_INPUT = 2
TAG_OUTPUT = 3

TIER_DIMS = {
    "small": [4, 8, 4, 2],
    "medium": [8, 16, 16, 4],
    "large": [16, 32, 32, 8],
}


@dataclass(frozen=True)
class LayerTrace:
    """Intermediate values for one dense layer (with optional ReLU)."""

    accumulators: List[int]
    rescaled: List[int]
    remainders: List[int]
    relu_r: List[int]
    relu_q: List[int]
    outputs: List[int]


@dataclass(frozen=True)
class QuantizedTrace:
    """Complete deterministic fixed-point forward pass trace."""

    layers: List[LayerTrace]
    output: List[int]


def check_int16(value: int, label: str = "value") -> int:
    """Validate that an integer fits in signed 16-bit range [-32768, 32767]."""
    iv = int(value)
    if iv < INT16_MIN or iv > INT16_MAX:
        raise ValueError(f"{label}={iv} out of int16 range [{INT16_MIN}, {INT16_MAX}]")
    return iv


def to_bn254_field(value: int) -> int:
    """Map any signed integer to its canonical representative in F_p."""
    return int(value) % BN254_SCALAR_PRIME


def quantize_array(values: np.ndarray, scale: int = SCALE) -> List[int]:
    """Quantize floating-point values to signed 16-bit fixed-point integers."""
    rounded = np.rint(np.asarray(values, dtype=np.float64) * scale).astype(np.int64)
    if np.any(rounded < INT16_MIN) or np.any(rounded > INT16_MAX):
        raise ValueError("Quantized values overflow signed 16-bit range")
    return [int(v) for v in rounded.tolist()]


def dequantize_array(values: Sequence[int], scale: int = SCALE) -> np.ndarray:
    """Convert fixed-point integers back to float64."""
    return np.asarray(values, dtype=np.float64) / float(scale)


def pack_signed_16bit_words(values: Sequence[int], group_size: int = 8) -> List[int]:
    """Pack signed 16-bit integers into BN254 field elements (8 values = 128 bits each).

    Each signed value v in [-32768, 32767] is biased by +32768 into [0, 65535]
    before packing so negative values do not wrap modulo p across slots.
    Trailing padding slots are zero.
    """
    if group_size <= 0 or group_size > 15:
        raise ValueError("group_size must be in [1, 15] so packed bits < 240 < 253")

    packed: List[int] = []
    for start in range(0, len(values), group_size):
        chunk = values[start : start + group_size]
        elem = 0
        for slot, val in enumerate(chunk):
            check_int16(val, f"values[{start + slot}]")
            unsigned_val = int(val) + INT16_OFFSET
            elem += unsigned_val << (16 * slot)
        packed.append(elem)
    return packed


def unpack_signed_16bit_words(
    packed: Sequence[int], count: int, group_size: int = 8
) -> List[int]:
    """Inverse of pack_signed_16bit_words for testing and verification."""
    unpacked: List[int] = []
    mask = (1 << 16) - 1
    for elem in packed:
        for slot in range(group_size):
            if len(unpacked) == count:
                return unpacked
            unsigned_val = (int(elem) >> (16 * slot)) & mask
            unpacked.append(unsigned_val - INT16_OFFSET)
    if len(unpacked) != count:
        raise ValueError(f"Expected {count} unpacked values, got {len(unpacked)}")
    return unpacked


def flatten_mlp_params(
    weights: Sequence[Sequence[Sequence[int]]],
    biases: Sequence[Sequence[int]],
    dims: Sequence[int],
) -> List[int]:
    """Flatten weights (row-major) and biases layer-by-layer in circuit order."""
    if len(weights) != len(dims) - 1 or len(biases) != len(dims) - 1:
        raise ValueError("Layer count mismatch between dims and weights/biases")

    flat: List[int] = []
    for layer_idx in range(len(dims) - 1):
        in_dim = dims[layer_idx]
        out_dim = dims[layer_idx + 1]
        w_mat = weights[layer_idx]
        b_vec = biases[layer_idx]
        if len(w_mat) != out_dim or len(b_vec) != out_dim:
            raise ValueError(f"Layer {layer_idx} output dimension mismatch")
        for i in range(out_dim):
            if len(w_mat[i]) != in_dim:
                raise ValueError(f"Layer {layer_idx} row {i} input dimension mismatch")
            for j in range(in_dim):
                flat.append(check_int16(w_mat[i][j], f"W[{layer_idx}][{i}][{j}]"))
        for i in range(out_dim):
            flat.append(check_int16(b_vec[i], f"b[{layer_idx}][{i}]"))
    return flat


def exact_floored_rescale(acc: int, scale: int = SCALE) -> Tuple[int, int]:
    """Compute exact Euclidean floored division: acc == z * scale + rem, 0 <= rem < scale."""
    z = acc // scale
    rem = acc % scale
    assert acc == z * scale + rem
    assert 0 <= rem < scale
    return z, rem


def bounded_relu(z: int, bound: int = RELU_BOUND) -> Tuple[int, int, int]:
    """Compute bounded ReLU decomposition z = r - q with r*q == 0 and 0 <= r, q < bound."""
    if abs(z) >= bound:
        raise ValueError(f"Pre-activation z={z} exceeds ReLU bound {bound}")
    if z >= 0:
        r, q = z, 0
    else:
        r, q = 0, -z
    assert z == r - q
    assert r * q == 0
    assert 0 <= r < bound and 0 <= q < bound
    return r, r, q


def forward_fixed_point(
    x: Sequence[int],
    weights: Sequence[Sequence[Sequence[int]]],
    biases: Sequence[Sequence[int]],
    dims: Sequence[int],
) -> QuantizedTrace:
    """Execute exact fixed-point MLP inference matching Circom arithmetic 1-to-1."""
    if len(x) != dims[0]:
        raise ValueError(f"Expected input length {dims[0]}, got {len(x)}")

    current = [check_int16(v, f"x[{idx}]") for idx, v in enumerate(x)]
    layer_traces: List[LayerTrace] = []
    num_layers = len(dims) - 1

    for layer_idx in range(num_layers):
        in_dim = dims[layer_idx]
        out_dim = dims[layer_idx + 1]
        is_hidden = layer_idx < num_layers - 1

        accs: List[int] = []
        zs: List[int] = []
        rems: List[int] = []
        rs: List[int] = []
        qs: List[int] = []
        outs: List[int] = []

        for i in range(out_dim):
            acc = sum(
                int(weights[layer_idx][i][j]) * int(current[j]) for j in range(in_dim)
            ) + int(biases[layer_idx][i]) * SCALE
            z, rem = exact_floored_rescale(acc)
            if is_hidden:
                out_val, r_val, q_val = bounded_relu(z)
            else:
                if abs(z) >= RELU_BOUND:
                    raise ValueError(f"Output z={z} exceeds signed bound {RELU_BOUND}")
                check_int16(z, f"y[{i}]")
                out_val, r_val, q_val = z, 0, 0

            accs.append(acc)
            zs.append(z)
            rems.append(rem)
            rs.append(r_val)
            qs.append(q_val)
            outs.append(out_val)

        layer_traces.append(
            LayerTrace(
                accumulators=accs,
                rescaled=zs,
                remainders=rems,
                relu_r=rs,
                relu_q=qs,
                outputs=outs,
            )
        )
        current = outs

    return QuantizedTrace(layers=layer_traces, output=current)


def forward_float32(
    x_float: np.ndarray,
    weights_float: Sequence[np.ndarray],
    biases_float: Sequence[np.ndarray],
) -> np.ndarray:
    """Reference float32 MLP forward pass for quantization error comparison."""
    h = np.asarray(x_float, dtype=np.float32)
    for idx, (w_mat, b_vec) in enumerate(zip(weights_float, biases_float)):
        h = np.asarray(w_mat, dtype=np.float32) @ h + np.asarray(b_vec, dtype=np.float32)
        if idx < len(weights_float) - 1:
            h = np.maximum(np.float32(0.0), h)
    return h


def build_synthetic_tier_weights(
    tier: str = "small", seed: int = 42
) -> Tuple[List[int], List[np.ndarray], List[np.ndarray]]:
    """Create deterministic float32 weights/biases for a named tier."""
    if tier not in TIER_DIMS:
        raise ValueError(f"Unknown tier {tier!r}; expected one of {list(TIER_DIMS)}")
    dims = TIER_DIMS[tier]
    rng = np.random.default_rng(seed)
    w_list: List[np.ndarray] = []
    b_list: List[np.ndarray] = []
    for fan_in, fan_out in zip(dims[:-1], dims[1:]):
        std = math.sqrt(2.0 / fan_in)
        w = rng.normal(0.0, std, size=(fan_out, fan_in)).astype(np.float32)
        b = rng.normal(0.0, 0.15, size=(fan_out,)).astype(np.float32)
        w_list.append(w)
        b_list.append(b)
    return dims, w_list, b_list


def quantize_mlp_params(
    weights_float: Sequence[np.ndarray], biases_float: Sequence[np.ndarray]
) -> Tuple[List[List[List[int]]], List[List[int]]]:
    """Quantize float weights and biases into nested signed 16-bit integer lists."""
    q_weights: List[List[List[int]]] = []
    q_biases: List[List[int]] = []
    for w_mat, b_vec in zip(weights_float, biases_float):
        q_weights.append([quantize_array(row) for row in w_mat])
        q_biases.append(quantize_array(b_vec))
    return q_weights, q_biases


def export_circom_private_inputs(
    x: Sequence[int],
    weights: Sequence[Sequence[Sequence[int]]],
    biases: Sequence[Sequence[int]],
    dims: Sequence[int],
    rho_theta: int,
    rho_x: int,
    rho_y: int,
    task_id: int,
    nonce: int,
) -> dict:
    """Export canonical BN254 field-element strings for Circom/SnarkJS witnesses.

    Note: public commitments (c_theta, c_x, c_y) are added by the JS Poseidon helper
    (scripts/compute_commitments.mjs) once circomlibjs is installed, ensuring 100%
    bit-exact Poseidon parameters with circomlib.
    """
    trace = forward_fixed_point(x, weights, biases, dims)
    flat_theta = flatten_mlp_params(weights, biases, dims)
    return {
        "dims": list(dims),
        "theta_packed": [str(v) for v in pack_signed_16bit_words(flat_theta)],
        "x_packed": [str(v) for v in pack_signed_16bit_words(x)],
        "y_packed": [str(v) for v in pack_signed_16bit_words(trace.output)],
        "theta_raw_count": len(flat_theta),
        "x_raw_count": len(x),
        "y_raw_count": len(trace.output),
        "y_signed": list(trace.output),
        "tags": {"model": TAG_MODEL, "input": TAG_INPUT, "output": TAG_OUTPUT},
        "circuit_signals": {
            "x": [str(to_bn254_field(v)) for v in x],
            "w1": [
                [str(to_bn254_field(v)) for v in row] for row in weights[0]
            ],
            "b1": [str(to_bn254_field(v)) for v in biases[0]],
            "w2": [
                [str(to_bn254_field(v)) for v in row] for row in weights[1]
            ],
            "b2": [str(to_bn254_field(v)) for v in biases[1]],
            "w3": [
                [str(to_bn254_field(v)) for v in row] for row in weights[2]
            ],
            "b3": [str(to_bn254_field(v)) for v in biases[2]],
            "rho_theta": str(to_bn254_field(rho_theta)),
            "rho_x": str(to_bn254_field(rho_x)),
            "rho_y": str(to_bn254_field(rho_y)),
            "task_id": str(to_bn254_field(task_id)),
            "nonce": str(to_bn254_field(nonce)),
        },
    }
