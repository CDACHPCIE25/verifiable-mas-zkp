"""Generate publication-grade vector PDF plots strictly from measured CSV/JSON logs."""

from __future__ import annotations

import json
import os
import shutil
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import numpy as np
import pandas as pd

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BENCH_DIR = os.path.join(REPO_ROOT, "benchmarks")
PLOTS_DIR = os.path.join(BENCH_DIR, "plots")
TEX_DIR = os.path.abspath(os.path.join(REPO_ROOT, "..", "ACCESS_latex_template_20260513"))

plt.rcParams.update(
    {
        "font.family": "serif",
        "font.size": 8.5,
        "axes.titlesize": 9,
        "axes.labelsize": 8.5,
        "xtick.labelsize": 7.8,
        "ytick.labelsize": 7.8,
        "legend.fontsize": 7.3,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
    }
)


def plot_architecture() -> str:
    """Create fig1_arch.pdf: clean 5-layer vector architecture diagram with math typography."""
    fig, ax = plt.subplots(figsize=(7.05, 3.35), dpi=600)
    ax.set_xlim(0, 110)
    ax.set_ylim(0, 56)
    ax.axis("off")

    layers = [
        (
            45.5,
            "#1f4e79",
            "#eaf1f8",
            "Layer 1: Multi-Agent Application & Task Layer",
            r"Requester & Provider AI Agents  |  Task Specification  |  Authorized Input Commitment ($c_x$)",
        ),
        (
            35.5,
            "#2a6f97",
            "#e8f4f8",
            "Layer 2: Interoperability & Canonical Envelope Layer",
            "MCP  |  A2A  |  ACP (legacy compat.)  |  ANP   —   Signed MessageEnvelope & Replay Guard",
        ),
        (
            25.5,
            "#2a9d8f",
            "#e8f6f4",
            "Layer 3: Off-Chain AI Inference & ZKP Proving Layer",
            r"Quantized MLP ($s=8$)  |  BN254 Groth16 + Packed Poseidon  |  Output Opening $(y, \rho_y)$",
        ),
        (
            15.5,
            "#6c5b7b",
            "#f1edf5",
            "Layer 4: Smart Contract Verification & Trust Layer (Local EVM)",
            "AgentRegistry  |  InferenceVerifier (TaskAuth + AgentEndorse EIP-191 + Batch)  |  Task Counter",
        ),
        (
            5.5,
            "#4a5568",
            "#edf0f4",
            "Layer 5: Audit, Provenance & Off-Chain Storage Layer",
            "Proof Artifacts & Logs  |  Verification Events  |  Dispute Path (recordDisputedOutcome)",
        ),
    ]

    box_x, box_w, box_h = 4, 92, 7.2
    for idx, (y, edge, fill, title, subtitle) in enumerate(layers):
        rect = FancyBboxPatch(
            (box_x, y),
            box_w,
            box_h,
            boxstyle="round,pad=0.3,rounding_size=1.2",
            linewidth=1.25,
            edgecolor=edge,
            facecolor=fill,
        )
        ax.add_patch(rect)
        # Left accent bar
        stripe = FancyBboxPatch(
            (box_x, y),
            2.2,
            box_h,
            boxstyle="round,pad=0.0,rounding_size=0.4",
            linewidth=0,
            facecolor=edge,
        )
        ax.add_patch(stripe)
        ax.text(
            box_x + 4.0,
            y + 4.7,
            title,
            va="center",
            ha="left",
            fontsize=8.3,
            fontweight="bold",
            color=edge,
        )
        ax.text(
            box_x + 4.0,
            y + 2.0,
            subtitle,
            va="center",
            ha="left",
            fontsize=6.15,
            color="#222222",
        )
        if idx < len(layers) - 1:
            y_next_top = layers[idx + 1][0] + box_h + 0.35
            arr = FancyArrowPatch(
                (50, y - 0.35),
                (50, y_next_top),
                arrowstyle="<|-|>",
                mutation_scale=9,
                linewidth=1.0,
                color="#4a5568",
            )
            ax.add_patch(arr)

    # Side bracket note for privacy boundary
    ax.plot([97.5, 99.0, 99.0, 97.5], [32.7, 32.7, 25.5, 25.5], color="#c0392b", linewidth=1.0)
    ax.text(
        100.0,
        29.1,
        "Private\nwitness\n" + r"$(\theta, x)$",
        va="center",
        ha="left",
        fontsize=6.4,
        color="#c0392b",
        fontweight="bold",
    )

    ax.set_title(
        "Five-Layer Verifiable Multi-Agent AI Reference Architecture",
        fontsize=9.4,
        fontweight="bold",
        color="#1a202c",
        pad=4,
    )

    os.makedirs(PLOTS_DIR, exist_ok=True)
    out_pdf = os.path.join(PLOTS_DIR, "fig1_arch.pdf")
    fig.savefig(out_pdf, format="pdf", bbox_inches="tight", pad_inches=0.14)
    plt.close(fig)

    if os.path.isdir(TEX_DIR):
        shutil.copy2(out_pdf, os.path.join(TEX_DIR, "fig1_arch.pdf"))
    return out_pdf


def plot_zk_scaling(zk_summary: dict) -> str:
    """Create fig2_zk_scaling.pdf: measured Groth16 proving vs verification scaling with IQR error bars."""
    tiers = ["small", "medium", "large"]
    labels = [
        f"Small\n(86 params,\n{zk_summary['summaries']['small']['constraints']:,} R1CS)",
        f"Medium\n(484 params,\n{zk_summary['summaries']['medium']['constraints']:,} R1CS)",
        f"Large\n(1,864 params,\n{zk_summary['summaries']['large']['constraints']:,} R1CS)",
    ]
    x = np.arange(len(tiers))

    prove_med = np.array([zk_summary["summaries"][t]["totalProveMs"]["median"] for t in tiers])
    prove_p25 = np.array([zk_summary["summaries"][t]["totalProveMs"]["p25"] for t in tiers])
    prove_p75 = np.array([zk_summary["summaries"][t]["totalProveMs"]["p75"] for t in tiers])
    prove_err = np.vstack([prove_med - prove_p25, prove_p75 - prove_med])

    ver_med = np.array([zk_summary["summaries"][t]["verifyMs"]["median"] for t in tiers])
    ver_p25 = np.array([zk_summary["summaries"][t]["verifyMs"]["p25"] for t in tiers])
    ver_p75 = np.array([zk_summary["summaries"][t]["verifyMs"]["p75"] for t in tiers])
    ver_err = np.vstack([ver_med - ver_p25, ver_p75 - ver_med])

    fig, ax = plt.subplots(figsize=(3.55, 2.65), dpi=600)
    ax.errorbar(
        x,
        prove_med,
        yerr=prove_err,
        fmt="-o",
        color="#1f4e79",
        linewidth=1.8,
        markersize=5,
        capsize=3,
        label="Witness + Groth16 Prove (median, IQR)",
    )
    ax.errorbar(
        x,
        ver_med,
        yerr=ver_err,
        fmt="--s",
        color="#c0392b",
        linewidth=1.6,
        markersize=4.5,
        capsize=3,
        label="Local Verification (median, IQR)",
    )

    for xi, pm, p75, vm, v25 in zip(x, prove_med, prove_p75, ver_med, ver_p25):
        ax.annotate(
            f"{pm:.0f} ms",
            (xi, p75),
            textcoords="offset points",
            xytext=(0, 6),
            ha="center",
            fontsize=7.3,
            color="#1f4e79",
            fontweight="bold",
        )
        ax.annotate(
            f"{vm:.1f} ms",
            (xi, v25),
            textcoords="offset points",
            xytext=(0, -10),
            ha="center",
            fontsize=7.3,
            color="#c0392b",
            fontweight="bold",
        )

    ax.set_yscale("log")
    ax.set_xlim(-0.4, 2.4)
    ax.set_ylim(4.0, max(prove_p75) * 3.2)
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Wall-Clock Time (ms, log scale)")
    ax.grid(True, which="both", linestyle=":", linewidth=0.5, alpha=0.7)
    ax.legend(loc="center left", bbox_to_anchor=(0.02, 0.44), frameon=True, framealpha=0.95)
    fig.tight_layout()

    os.makedirs(PLOTS_DIR, exist_ok=True)
    out_pdf = os.path.join(PLOTS_DIR, "fig2_zk_scaling.pdf")
    fig.savefig(out_pdf, format="pdf", bbox_inches="tight")
    plt.close(fig)

    if os.path.isdir(TEX_DIR):
        shutil.copy2(out_pdf, os.path.join(TEX_DIR, "fig2_zk_scaling.pdf"))
    return out_pdf


def plot_gas_and_interop(gas_json: dict, interop_json: dict) -> str:
    """Create fig3_gas_interop.pdf: (a) local Hardhat EVM gas and (b) gateway vs native latency."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.25, 3.05), dpi=600)

    # Panel (a): Gas per proof (Single vs Batch N=1, 5, 10)
    batch_keys = ["N_1", "N_5", "N_10"]
    batch_labels = ["Single\n(N=1)", "Batch\n(N=1)", "Batch\n(N=5)", "Batch\n(N=10)"]
    single_gas = gas_json["operations"]["verifyInference_single_baseline"] / 1000.0
    per_proof_k = [single_gas] + [
        gas_json["batchComparison"][k]["batchGasPerProof"] / 1000.0 for k in batch_keys
    ]
    colors = ["#5b6d82", "#3b7ea1", "#2a6f97", "#184e77"]
    bars = ax1.bar(np.arange(len(batch_labels)), per_proof_k, color=colors, width=0.55)
    ax1.set_xticks(np.arange(len(batch_labels)))
    ax1.set_xticklabels(batch_labels)
    ax1.set_ylabel("Gas per Verified Proof (kGas)")
    ax1.set_title("(a) Local Hardhat EVM Verification Gas", pad=22)
    ax1.set_ylim(0, max(per_proof_k) * 1.24)
    ax1.grid(axis="y", linestyle=":", linewidth=0.5, alpha=0.7)

    annotations = [
        f"{per_proof_k[0]:.1f}k",
        f"{per_proof_k[1]:.1f}k",
        f"{per_proof_k[2]:.1f}k\n(-{gas_json['batchComparison']['N_5']['savingsPct']:.1f}%)",
        f"{per_proof_k[3]:.1f}k\n(-{gas_json['batchComparison']['N_10']['savingsPct']:.1f}%)",
    ]
    for bar, txt in zip(bars, annotations):
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + 7,
            txt,
            ha="center",
            va="bottom",
            fontsize=6.9,
            fontweight="bold",
        )

    # Panel (b): Native direct vs Gateway translation latency (N=100 localhost trials)
    pairs = list(interop_json["overheadSummary"].keys())
    x2 = np.arange(len(pairs))
    width = 0.37

    direct_med = np.array([interop_json["overheadSummary"][p]["directMedianMs"] for p in pairs])
    direct_p25 = np.array([interop_json["nativeDirect"][p.split("->")[0]]["p25"] for p in pairs])
    direct_p75 = np.array([interop_json["nativeDirect"][p.split("->")[0]]["p75"] for p in pairs])
    direct_err = np.vstack([direct_med - direct_p25, direct_p75 - direct_med])

    gw_med = np.array([interop_json["overheadSummary"][p]["gatewayMedianMs"] for p in pairs])
    gw_p25 = np.array([interop_json["gatewayTranslation"][p]["p25"] for p in pairs])
    gw_p75 = np.array([interop_json["gatewayTranslation"][p]["p75"] for p in pairs])
    gw_err = np.vstack([gw_med - gw_p25, gw_p75 - gw_med])

    b1 = ax2.bar(
        x2 - width / 2,
        direct_med,
        width,
        yerr=direct_err,
        capsize=2.5,
        color="#6c757d",
        label="Native Direct",
    )
    b2 = ax2.bar(
        x2 + width / 2,
        gw_med,
        width,
        yerr=gw_err,
        capsize=2.5,
        color="#2a9d8f",
        label="Gateway Translation",
    )
    ax2.set_xticks(x2)
    ax2.set_xticklabels([p.upper() for p in pairs])
    ax2.set_ylabel("Localhost Request Latency (ms)")
    ax2.set_title("(b) Localhost Protocol Latency (N=100)", pad=22)
    ax2.set_ylim(0, max(np.max(direct_p75), np.max(gw_p75)) * 1.48)
    ax2.grid(axis="y", linestyle=":", linewidth=0.5, alpha=0.7)
    ax2.legend(
        loc="lower center",
        bbox_to_anchor=(0.5, 1.01),
        ncol=2,
        frameon=False,
        columnspacing=1.2,
        handletextpad=0.5,
        fontsize=7.2,
    )

    for bar, top_y in zip(b1, direct_p75):
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0 - 0.03,
            top_y + 0.28,
            f"{bar.get_height():.2f}",
            ha="center",
            va="bottom",
            fontsize=6.1,
        )
    for bar, top_y, p in zip(b2, gw_p75, pairs):
        delta = interop_json["overheadSummary"][p]["pairedMedianDeltaMs"]
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0 + 0.05,
            top_y + 1.15,
            f"{bar.get_height():.2f}\n({delta:+.2f})",
            ha="center",
            va="bottom",
            fontsize=6.0,
            color="#1b6b61",
            fontweight="bold",
        )

    fig.tight_layout()
    fig.subplots_adjust(wspace=0.27, top=0.82)
    out_pdf = os.path.join(PLOTS_DIR, "fig3_gas_interop.pdf")
    fig.savefig(out_pdf, format="pdf", bbox_inches="tight", pad_inches=0.08)
    plt.close(fig)

    if os.path.isdir(TEX_DIR):
        shutil.copy2(out_pdf, os.path.join(TEX_DIR, "fig3_gas_interop.pdf"))
    return out_pdf


def main() -> None:
    with open(os.path.join(BENCH_DIR, "zk_summary.json"), encoding="utf-8") as f:
        zk_summary = json.load(f)
    with open(os.path.join(BENCH_DIR, "gas_results.json"), encoding="utf-8") as f:
        gas_json = json.load(f)
    with open(os.path.join(BENCH_DIR, "interop_summary.json"), encoding="utf-8") as f:
        interop_json = json.load(f)

    _ = pd.read_csv(os.path.join(BENCH_DIR, "zk_trials.csv"))
    _ = pd.read_csv(os.path.join(BENCH_DIR, "interop_trials.csv"))

    p0 = plot_architecture()
    p1 = plot_zk_scaling(zk_summary)
    p2 = plot_gas_and_interop(gas_json, interop_json)
    print("Generated vector plots:")
    print(" -", p0)
    print(" -", p1)
    print(" -", p2)


if __name__ == "__main__":
    main()
