"""Automated localhost HTTP benchmark for Interop Gateway vs Native Baseline (N=100 trials)."""

from __future__ import annotations

import asyncio
import csv
import json
import os
import socket
import sys
import threading
import time
from typing import Dict, List, Tuple
import httpx
import numpy as np
import uvicorn
from eth_account import Account

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)

from interop.adapters import get_adapter
from interop.envelope import MessageEnvelope, ProtocolName, sign_envelope
from interop.gateway import create_app

PROTOCOLS: Tuple[ProtocolName, ...] = ("mcp", "a2a", "acp", "anp")
CROSS_PAIRS: Tuple[Tuple[ProtocolName, ProtocolName], ...] = (
    ("mcp", "a2a"),
    ("a2a", "anp"),
    ("acp", "a2a"),
    ("anp", "mcp"),
)
TEST_PRIVATE_KEY = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _summarize(values: List[float]) -> Dict[str, float]:
    arr = np.asarray(values, dtype=np.float64)
    p25 = float(np.percentile(arr, 25))
    med = float(np.percentile(arr, 50))
    p75 = float(np.percentile(arr, 75))
    p95 = float(np.percentile(arr, 95))
    return {
        "n": len(values),
        "median": round(med, 3),
        "iqr": round(p75 - p25, 3),
        "p25": round(p25, 3),
        "p75": round(p75, 3),
        "p95": round(p95, 3),
        "mean": round(float(np.mean(arr)), 3),
        "std": round(float(np.std(arr, ddof=1)) if len(values) > 1 else 0.0, 3),
    }


def _make_wire_message(src: ProtocolName, dst: ProtocolName, nonce: int) -> dict:
    acct = Account.from_key(TEST_PRIVATE_KEY)
    now = int(time.time())
    env = MessageEnvelope(
        message_id=f"bench-{src}-{dst}-{nonce}",
        correlation_id=f"corr-{nonce}",
        agent_id="agent-alpha-01",
        recipient_id="agent-beta-02",
        task_id=5000 + nonce,
        nonce=nonce,
        created_at=now,
        expiry=now + 3600,
        source_protocol=src,
        target_protocol=dst,
        protocol_version="1.0.0",
        capability="mlp_small_inference",
        payload={"tier": "small", "sample": nonce},
        model_id="mlp-small-v1",
        model_version=1,
        circuit_id="mlp-small-v1",
        model_commitment="10243297290647983794386581964130099981876150248002131094776344096442657006601",
        input_commitment="9469934072146482988590557144212465965641951370946625753308940341577706932295",
        output_commitment="12334529455613538691057142929064187837393905589173772474274778996235434531136",
        proof_ref="ipfs://bafy-small-groth16-proof",
        verification_status="verified",
        tx_ref="0xlocalhardhattx",
        signer_address=acct.address,
    )
    signed = sign_envelope(env, TEST_PRIVATE_KEY)
    return get_adapter(src).to_wire(signed)


def _paired_bootstrap_ci(
    gw_vals: List[float], dir_vals: List[float], n_boot: int = 4000, seed: int = 42
) -> dict:
    """Compute paired trial differences d_t = gw_t - dir_t, median, IQR, and 95% bootstrap CI."""
    diffs = np.asarray(gw_vals, dtype=np.float64) - np.asarray(dir_vals, dtype=np.float64)
    rng = np.random.default_rng(seed)
    n = len(diffs)
    boot_meds = np.empty(n_boot, dtype=np.float64)
    for b in range(n_boot):
        idx = rng.integers(0, n, size=n)
        boot_meds[b] = np.median(diffs[idx])
    p25 = float(np.percentile(diffs, 25))
    med = float(np.percentile(diffs, 50))
    p75 = float(np.percentile(diffs, 75))
    ci_low = float(np.percentile(boot_meds, 2.5))
    ci_high = float(np.percentile(boot_meds, 97.5))
    sd = float(np.std(diffs, ddof=1)) if n > 1 else 0.0
    mde_80 = 2.80 * sd / np.sqrt(n) if n > 0 else 0.0
    return {
        "pairedMedianDeltaMs": round(med, 3),
        "pairedIqrMs": round(p75 - p25, 3),
        "pairedStdMs": round(sd, 3),
        "minDetectableEffect80PctMs": round(float(mde_80), 3),
        "bootstrapCi95LowMs": round(ci_low, 3),
        "bootstrapCi95HighMs": round(ci_high, 3),
        "spansZero": bool(ci_low <= 0.0 <= ci_high),
    }


def _microbench_translation_only(n_trials: int = 1000) -> dict:
    """Measure pure in-process translation cost (from_wire + CapabilityMatrix + to_wire) in microseconds."""
    from interop.adapters import CapabilityMatrix
    matrix = CapabilityMatrix()
    out = {}
    for s, d in CROSS_PAIRS:
        label = f"{s}->{d}"
        wire_msg = _make_wire_message(s, d, nonce=80000)
        src_ad = get_adapter(s)
        dst_ad = get_adapter(d)
        for _ in range(50):
            env = src_ad.from_wire(wire_msg, target_protocol=d)
            prof = matrix.assert_compatible(env, d, None)
            _ = dst_ad.to_wire(env, version=prof.version)
        us_vals = []
        for _ in range(n_trials):
            t0 = time.perf_counter_ns()
            env = src_ad.from_wire(wire_msg, target_protocol=d)
            prof = matrix.assert_compatible(env, d, None)
            _ = dst_ad.to_wire(env, version=prof.version)
            us_vals.append((time.perf_counter_ns() - t0) / 1000.0)
        arr = np.asarray(us_vals, dtype=np.float64)
        out[label] = {
            "n": n_trials,
            "medianUs": round(float(np.percentile(arr, 50)), 2),
            "iqrUs": round(float(np.percentile(arr, 75) - np.percentile(arr, 25)), 2),
            "p95Us": round(float(np.percentile(arr, 95)), 2),
        }
    return out


def _bench_sig_off_http(trials: int = 100) -> dict:
    """Run paired interleaved HTTP benchmark with ECDSA verification disabled to isolate HTTP + translation cost."""
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    app = create_app(enforce_replay=False, enable_sig_check=False)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    native_lat: Dict[ProtocolName, List[float]] = {p: [] for p in PROTOCOLS}
    gw_lat: Dict[str, List[float]] = {f"{s}->{d}": [] for s, d in CROSS_PAIRS}
    with httpx.Client(base_url=base_url, timeout=5.0) as client:
        for _ in range(50):
            try:
                if client.get("/health").status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)
        native_msgs = {p: _make_wire_message(p, p, nonce=600 + i) for i, p in enumerate(PROTOCOLS)}
        pair_msgs = {f"{s}->{d}": _make_wire_message(s, d, nonce=700 + i) for i, (s, d) in enumerate(CROSS_PAIRS)}
        for _ in range(20):
            for p in PROTOCOLS:
                client.post(f"/native/{p}", json={"message": native_msgs[p]})
            for s, d in CROSS_PAIRS:
                client.post("/translate", json={"source_protocol": s, "target_protocol": d, "message": pair_msgs[f"{s}->{d}"], "check_replay": False})
        for _ in range(trials):
            for p in PROTOCOLS:
                t0 = time.perf_counter()
                client.post(f"/native/{p}", json={"message": native_msgs[p]})
                native_lat[p].append((time.perf_counter() - t0) * 1000.0)
            for s, d in CROSS_PAIRS:
                lbl = f"{s}->{d}"
                t0 = time.perf_counter()
                client.post("/translate", json={"source_protocol": s, "target_protocol": d, "message": pair_msgs[lbl], "check_replay": False})
                gw_lat[lbl].append((time.perf_counter() - t0) * 1000.0)
    server.should_exit = True
    thread.join(timeout=3.0)
    res = {}
    for s, d in CROSS_PAIRS:
        lbl = f"{s}->{d}"
        paired = _paired_bootstrap_ci(gw_lat[lbl], native_lat[s])
        res[lbl] = {
            "directMedianMs": round(float(np.median(native_lat[s])), 3),
            "gatewayMedianMs": round(float(np.median(gw_lat[lbl])), 3),
            **paired,
        }
    return res


def _verify_all_16_pairs(client: httpx.Client) -> dict:
    """Verify full 4x4 directed conformance matrix (12 cross-protocol + 4 identity paths)."""
    matrix = []
    passed = 0
    nonce_counter = 50000
    for src in PROTOCOLS:
        for dst in PROTOCOLS:
            nonce_counter += 1
            wire_msg = _make_wire_message(src, dst, nonce=nonce_counter)
            r = client.post(
                "/translate",
                json={
                    "source_protocol": src,
                    "target_protocol": dst,
                    "message": wire_msg,
                    "check_replay": False,
                },
            )
            ok = r.status_code == 200
            if ok:
                body = r.json()
                ok = bool(body.get("signature_valid", True))
                passed += 1
            matrix.append(
                {
                    "pair": f"{src}->{dst}",
                    "kind": "identity" if src == dst else "cross",
                    "httpStatus": r.status_code,
                    "passed": ok,
                }
            )
    return {"totalPairs": len(matrix), "passedPairs": passed, "matrix": matrix}


async def measure_concurrent_throughput(
    base_url: str, total_requests: int = 200, concurrency: int = 16, runs: int = 5
) -> dict:
    wire_msg = _make_wire_message("mcp", "a2a", nonce=90001)
    run_results = []

    async with httpx.AsyncClient(base_url=base_url, timeout=10.0) as client:
        for run_idx in range(1, runs + 1):
            sem = asyncio.Semaphore(concurrency)
            failures = 0
            latencies_ms: List[float] = []

            async def one_call() -> None:
                nonlocal failures
                async with sem:
                    t_req = time.perf_counter()
                    resp = await client.post(
                        "/translate",
                        json={
                            "source_protocol": "mcp",
                            "target_protocol": "a2a",
                            "message": wire_msg,
                            "check_replay": False,
                        },
                    )
                    latencies_ms.append((time.perf_counter() - t_req) * 1000.0)
                    if resp.status_code != 200:
                        failures += 1

            t0 = time.perf_counter()
            await asyncio.gather(*(one_call() for _ in range(total_requests)))
            elapsed = time.perf_counter() - t0
            arr = np.asarray(latencies_ms, dtype=np.float64)
            run_results.append(
                {
                    "run": run_idx,
                    "failures": failures,
                    "elapsedSec": round(elapsed, 4),
                    "throughputReqPerSec": round(total_requests / elapsed, 2),
                    "p50LatencyMs": round(float(np.percentile(arr, 50)), 3),
                    "p95LatencyMs": round(float(np.percentile(arr, 95)), 3),
                }
            )

    rps_vals = [r["throughputReqPerSec"] for r in run_results]
    p50_vals = [r["p50LatencyMs"] for r in run_results]
    p95_vals = [r["p95LatencyMs"] for r in run_results]
    return {
        "totalRequestsPerRun": total_requests,
        "concurrency": concurrency,
        "runs": runs,
        "totalFailures": sum(r["failures"] for r in run_results),
        "medianThroughputReqPerSec": round(float(np.percentile(rps_vals, 50)), 2),
        "iqrThroughputReqPerSec": round(
            float(np.percentile(rps_vals, 75) - np.percentile(rps_vals, 25)), 2
        ),
        "medianP50LatencyMs": round(float(np.percentile(p50_vals, 50)), 3),
        "medianP95LatencyMs": round(float(np.percentile(p95_vals, 50)), 3),
        "perRun": run_results,
    }


def main(trials: int = 100) -> None:
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    app = create_app(enforce_replay=False)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)

    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    # Wait for server startup
    with httpx.Client(base_url=base_url, timeout=5.0) as client:
        for _ in range(50):
            try:
                r = client.get("/health")
                if r.status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)

        csv_rows = []
        native_stats = {}
        gateway_stats = {}
        failures = 0

        # Pre-generate signed messages so signing time is isolated from transport/translation benchmark
        native_msgs = {p: _make_wire_message(p, p, nonce=100 + i) for i, p in enumerate(PROTOCOLS)}
        pair_msgs = {
            f"{s}->{d}": _make_wire_message(s, d, nonce=200 + i)
            for i, (s, d) in enumerate(CROSS_PAIRS)
        }

        # Warm-up (20 iterations to stabilize ASGI, Pydantic, and eth_account caches)
        for _ in range(20):
            for p in PROTOCOLS:
                client.post(f"/native/{p}", json={"message": native_msgs[p]})
            for s, d in CROSS_PAIRS:
                client.post(
                    "/translate",
                    json={"source_protocol": s, "target_protocol": d, "message": pair_msgs[f"{s}->{d}"], "check_replay": False},
                )

        # Interleaved direct vs gateway trials (N=100 each) to eliminate thermal/frequency drift
        native_latencies: Dict[ProtocolName, List[float]] = {p: [] for p in PROTOCOLS}
        gateway_latencies: Dict[str, List[float]] = {f"{s}->{d}": [] for s, d in CROSS_PAIRS}

        for t in range(1, trials + 1):
            for p in PROTOCOLS:
                t0 = time.perf_counter()
                r = client.post(f"/native/{p}", json={"message": native_msgs[p]})
                dt_ms = (time.perf_counter() - t0) * 1000.0
                if r.status_code != 200:
                    failures += 1
                native_latencies[p].append(dt_ms)
                csv_rows.append(["native", p, t, round(dt_ms, 4), r.status_code == 200])

            for s, d in CROSS_PAIRS:
                label = f"{s}->{d}"
                t0 = time.perf_counter()
                r = client.post(
                    "/translate",
                    json={
                        "source_protocol": s,
                        "target_protocol": d,
                        "message": pair_msgs[label],
                        "check_replay": False,
                    },
                )
                dt_ms = (time.perf_counter() - t0) * 1000.0
                if r.status_code != 200:
                    failures += 1
                gateway_latencies[label].append(dt_ms)
                csv_rows.append(["gateway", label, t, round(dt_ms, 4), r.status_code == 200])

        conformance_matrix = _verify_all_16_pairs(client)

        for p in PROTOCOLS:
            native_stats[p] = _summarize(native_latencies[p])
        for s, d in CROSS_PAIRS:
            label = f"{s}->{d}"
            gateway_stats[label] = _summarize(gateway_latencies[label])

    throughput = asyncio.run(measure_concurrent_throughput(base_url))

    server.should_exit = True
    thread.join(timeout=3.0)

    overhead_by_pair = {}
    for s, d in CROSS_PAIRS:
        label = f"{s}->{d}"
        t_dir = native_stats[s]["median"]
        t_gw = gateway_stats[label]["median"]
        delta = t_gw - t_dir
        rel = (delta / t_dir * 100.0) if t_dir > 0 else 0.0
        paired = _paired_bootstrap_ci(gateway_latencies[label], native_latencies[s])
        overhead_by_pair[label] = {
            "directMedianMs": t_dir,
            "gatewayMedianMs": t_gw,
            "deltaTransMs": round(delta, 3),
            "overheadPct": round(rel, 2),
            **paired,
        }

    all_native_meds = [v["median"] for v in native_stats.values()]
    all_gw_meds = [v["median"] for v in gateway_stats.values()]
    pooled_native = [v for vals in native_latencies.values() for v in vals]
    pooled_gw = [v for vals in gateway_latencies.values() for v in vals]

    translation_micro = _microbench_translation_only(1000)
    sig_off_http = _bench_sig_off_http(trials)

    csv_path = os.path.join(REPO_ROOT, "benchmarks", "interop_trials.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["mode", "target", "trial", "latency_ms", "ok"])
        writer.writerows(csv_rows)

    summary = {
        "trialsPerSeries": trials,
        "failures": failures,
        "conformanceMatrix16": conformance_matrix,
        "nativeDirect": native_stats,
        "gatewayTranslation": gateway_stats,
        "overheadSummary": overhead_by_pair,
        "overallMedianDirectMs": round(float(np.median(all_native_meds)), 3),
        "overallMedianGatewayMs": round(float(np.median(all_gw_meds)), 3),
        "pooledMedianDirectMs": round(float(np.median(pooled_native)), 3),
        "pooledMedianGatewayMs": round(float(np.median(pooled_gw)), 3),
        "translationOnlyMicrobench": translation_micro,
        "signatureOffHttpAblation": sig_off_http,
        "concurrentThroughput": throughput,
    }
    json_path = os.path.join(REPO_ROOT, "benchmarks", "interop_summary.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
