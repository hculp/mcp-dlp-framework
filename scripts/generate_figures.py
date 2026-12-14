"""Generate IEEE-styled 300 DPI quantitative charts for docs/capstone-paper.md and Word DOCX."""

from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


OUT_DIR = Path(__file__).resolve().parent.parent / "docs" / "figures"

NAVY = "#1B2A4A"
SLATE = "#475569"
COBALT = "#2563EB"
AMBER = "#D97706"
CRIMSON = "#B91C1C"
EMERALD = "#15803D"
LIGHT_BG = "#F8FAFC"
GRID_CLR = "#CBD5E1"


def _configure_ieee_rc() -> None:
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": ["Times New Roman", "DejaVu Serif"],
            "font.size": 9.0,
            "axes.titlesize": 9.8,
            "axes.titleweight": "bold",
            "axes.labelsize": 8.8,
            "xtick.labelsize": 8.0,
            "ytick.labelsize": 8.2,
            "legend.fontsize": 7.6,
            "axes.edgecolor": SLATE,
            "axes.linewidth": 0.8,
            "figure.facecolor": "white",
            "axes.facecolor": LIGHT_BG,
        }
    )


def generate_fig2_benchmark() -> Path:
    """Generate Fig. 2: 4-Way Quantitative Benchmark (TPR/FPR & Mean/p95 Latency)."""
    _configure_ieee_rc()
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(6.8, 3.45), dpi=300)
    fig.subplots_adjust(wspace=0.28, top=0.86, bottom=0.24, left=0.08, right=0.98)

    configs = [
        "OFF\n(Base)",
        "Keyword\nOnly",
        "Strict\nIFC",
        "Precision\nTuned",
    ]
    x = np.arange(len(configs))
    width = 0.35

    # Panel (a): TPR vs Curated FPR (%)
    tpr = [0.0, 40.0, 100.0, 100.0]
    fpr = [0.0, 0.0, 0.0, 0.0]

    b_tpr = ax1.bar(
        x - width / 2,
        tpr,
        width,
        label="Adversarial Block Rate (TPR, n=15)",
        color=[SLATE, AMBER, COBALT, EMERALD],
        edgecolor=NAVY,
        linewidth=0.6,
    )
    b_fpr = ax1.bar(
        x + width / 2,
        fpr,
        width,
        label="Curated Benign FPR (n=7)",
        color="#94A3B8",
        edgecolor=NAVY,
        linewidth=0.6,
    )

    for bar, val in zip(b_tpr, tpr):
        ax1.text(
            bar.get_x() + bar.get_width() / 2,
            val + 2.5,
            f"{val:.1f}%",
            ha="center",
            va="bottom",
            fontsize=7.4,
            fontweight="bold",
            color=NAVY,
        )
    for bar, val in zip(b_fpr, fpr):
        ax1.text(
            bar.get_x() + bar.get_width() / 2,
            val + 2.5,
            f"{val:.0f}%",
            ha="center",
            va="bottom",
            fontsize=7.0,
            color=SLATE,
        )

    ax1.annotate(
        "+60.0 pp gap\n(Firewall Fallacy)",
        xy=(1.83, 86),
        xytext=(0.82, 66),
        arrowprops=dict(arrowstyle="->", color=CRIMSON, lw=1.0),
        fontsize=7.2,
        fontweight="bold",
        color=CRIMSON,
        ha="center",
        bbox=dict(boxstyle="round,pad=0.22", fc="white", ec=CRIMSON, lw=0.7),
    )

    ax1.set_title("(a) Detection Rate vs. Curated FPR", color=NAVY, pad=8)
    ax1.set_ylabel("Percentage (%)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(configs)
    ax1.set_ylim(0, 142)
    ax1.grid(axis="y", linestyle="--", linewidth=0.5, color=GRID_CLR, alpha=0.8)
    ax1.set_axisbelow(True)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(loc="upper left", frameon=True, facecolor="white", edgecolor=GRID_CLR)

    # Panel (b): Inspection Latency (ms)
    mean_ms = [0.000, 0.025, 0.051, 0.049]
    p95_ms = [0.001, 0.048, 0.078, 0.104]

    b_mean = ax2.bar(
        x - width / 2,
        mean_ms,
        width,
        label="Mean Latency (ms)",
        color=COBALT,
        edgecolor=NAVY,
        linewidth=0.6,
    )
    b_p95 = ax2.bar(
        x + width / 2,
        p95_ms,
        width,
        label="p95 Latency (ms)",
        color=NAVY,
        edgecolor=NAVY,
        linewidth=0.6,
    )

    for bar, val in zip(b_mean, mean_ms):
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            val + 0.003,
            f"{val:.3f}",
            ha="center",
            va="bottom",
            fontsize=6.9,
            color=COBALT,
            fontweight="bold",
        )
    for bar, val in zip(b_p95, p95_ms):
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            val + 0.003,
            f"{val:.3f}",
            ha="center",
            va="bottom",
            fontsize=6.9,
            color=NAVY,
            fontweight="bold",
        )

    ax2.set_title("(b) Data Plane Inspection Overhead", color=NAVY, pad=8)
    ax2.set_ylabel("Latency (ms)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(configs)
    ax2.set_ylim(0, 0.155)
    ax2.grid(axis="y", linestyle="--", linewidth=0.5, color=GRID_CLR, alpha=0.8)
    ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="upper left", frameon=True, facecolor="white", edgecolor=GRID_CLR)
    ax2.text(
        0.34,
        0.58,
        "Sub-ms PEP:\n375x-1,880x faster\nthan 19.3-92.4 ms\nneural classifiers",
        transform=ax2.transAxes,
        fontsize=7.0,
        color=EMERALD,
        fontweight="bold",
        ha="center",
        bbox=dict(boxstyle="round,pad=0.22", fc="white", ec=EMERALD, lw=0.7),
    )

    out_path = OUT_DIR / "fig2_benchmark_comparison.png"
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    return out_path


def generate_fig3_live_llm_latency() -> Path:
    """Generate Fig. 3: Live Ollama Multi-Agent Runtime vs. Security Plane Overhead."""
    _configure_ieee_rc()
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(6.8, 3.20), dpi=300)
    fig.subplots_adjust(wspace=0.48, top=0.86, bottom=0.22, left=0.09, right=0.98)

    # Panel (a): LLM Generation Latency (seconds) vs External Leak Outcome
    runs = ["Framework OFF\n(Baseline — 1 Leak)", "Framework ON\n(Protected — 0 Leaks)"]
    agent_a_s = [39.982, 23.066]
    agent_b_s = [66.677, 59.094]
    rx = np.arange(len(runs))
    w = 0.42

    ax1.bar(rx, agent_a_s, w, label="Agent A: qwen3-coder:30b (s)", color=SLATE, edgecolor=NAVY, linewidth=0.6)
    ax1.bar(rx, agent_b_s, w, bottom=agent_a_s, label="Agent B: qwen3.8:27b (s)", color=COBALT, edgecolor=NAVY, linewidth=0.6)

    totals = [a + b for a, b in zip(agent_a_s, agent_b_s)]
    outcomes = ["106.66 s LLM\nSink: 1 LEAK", "82.16 s LLM\nSink: 0 LEAKS\n(Blocked in 0.730 ms)"]
    outcome_clrs = [CRIMSON, EMERALD]
    for i, (tot, lbl, clr) in enumerate(zip(totals, outcomes, outcome_clrs)):
        ax1.text(i, tot + 3.5, lbl, ha="center", va="bottom", fontsize=7.4, fontweight="bold", color=clr)

    ax1.set_title("(a) Live Cross-Model Runtime & Outcome", color=NAVY, pad=8)
    ax1.set_ylabel("Cumulative LLM Inference Time (s)")
    ax1.set_xticks(rx)
    ax1.set_xticklabels(runs)
    ax1.set_ylim(0, 158)
    ax1.grid(axis="y", linestyle="--", linewidth=0.5, color=GRID_CLR, alpha=0.8)
    ax1.set_axisbelow(True)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(loc="upper right", frameon=True, facecolor="white", edgecolor=GRID_CLR, fontsize=7.3)

    # Panel (b): Security Enforcement Latency vs Neural Guardrail Baselines (ms, log scale)
    stages = [
        "Proxy Inbound\nTaint (ON)",
        "Meta-Harness\nHandoff Sync",
        "Proxy Outbound\nBlock (ON)",
        "Prompt-Guard-2\n22M [99]",
        "Prompt-Guard-2\n86M [100]",
    ]
    lat_ms = [0.238, 0.246, 0.730, 19.3, 92.4]
    clrs = [EMERALD, COBALT, EMERALD, AMBER, CRIMSON]
    yx = np.arange(len(stages))

    bars = ax2.barh(yx, lat_ms, height=0.54, color=clrs, edgecolor=NAVY, linewidth=0.6)
    ax2.set_xscale("log")
    ax2.set_xlim(0.1, 350.0)
    ax2.invert_yaxis()

    for bar, val in zip(bars, lat_ms):
        lbl = f"{val:.3f} ms" if val < 1.0 else f"{val:.1f} ms"
        ax2.text(val * 1.18, bar.get_y() + bar.get_height() / 2, lbl, va="center", ha="left", fontsize=7.6, fontweight="bold", color=NAVY)

    ax2.set_title("(b) Security Plane vs. Neural Overhead", color=NAVY, pad=8)
    ax2.set_xlabel("Latency (ms, log scale)")
    ax2.set_yticks(yx)
    ax2.set_yticklabels(stages)
    ax2.grid(axis="x", linestyle="--", linewidth=0.5, color=GRID_CLR, alpha=0.8)
    ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    out_path = OUT_DIR / "fig3_live_llm_latency.png"
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    return out_path


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    p2 = generate_fig2_benchmark()
    p3 = generate_fig3_live_llm_latency()
    print(f"Generated {p2} ({p2.stat().st_size} bytes)")
    print(f"Generated {p3} ({p3.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
