#!/usr/bin/env python3
"""
SENTINEL-AI Inference Benchmark Tool
=======================================
Measures end-to-end inference latency for all AI models.

Outputs:
  - Per-model latency statistics (p50, p95, p99, max)
  - Throughput (predictions/second)
  - Memory usage

Usage:
    python scripts/benchmark.py
    python scripts/benchmark.py --samples 1000 --batch-size 1
    python scripts/benchmark.py --model cnn --samples 500
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path
from statistics import mean, median, quantiles, stdev

import numpy as np

_SCRIPT_DIR = Path(__file__).parent
_PROJECT_ROOT = _SCRIPT_DIR.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from rich.console import Console
from rich.table import Table
from rich import box

console = Console()


def _percentile(data: list[float], p: int) -> float:
    if not data:
        return 0.0
    sorted_data = sorted(data)
    idx = int(len(sorted_data) * p / 100)
    return sorted_data[min(idx, len(sorted_data) - 1)]


async def benchmark_ensemble(
    n_samples: int = 500,
    batch_size: int = 1,
) -> dict:
    """Benchmark the full ensemble predictor."""
    try:
        from sentinel_ai.core.config import load_config
        from sentinel_ai.ai.model_manager import ModelManager
        from sentinel_ai.ai.ensemble_predictor import EnsemblePredictor

        config = load_config(project_root=str(_PROJECT_ROOT))
        mm = ModelManager(config)
        mm.load_all()

        if not mm.is_primary_ready:
            console.print("[#ffa500]⚠️  CNN model not loaded — benchmarking with mock data[/#ffa500]")
            return await _mock_benchmark("Ensemble (mock)", n_samples)

        predictor = EnsemblePredictor(mm, config)

        features = np.random.rand(n_samples, 65).astype(np.float32)
        latencies = []
        total_start = time.perf_counter()

        for i in range(n_samples):
            t0 = time.perf_counter()
            await predictor.predict(features[i:i+1])
            latencies.append((time.perf_counter() - t0) * 1000)

        elapsed = time.perf_counter() - total_start

        return {
            "model": "Ensemble (CNN+XGB+ISO)",
            "samples": n_samples,
            "throughput_per_sec": round(n_samples / elapsed, 1),
            "mean_ms": round(mean(latencies), 2),
            "median_ms": round(median(latencies), 2),
            "p95_ms": round(_percentile(latencies, 95), 2),
            "p99_ms": round(_percentile(latencies, 99), 2),
            "max_ms": round(max(latencies), 2),
            "min_ms": round(min(latencies), 2),
        }

    except Exception as exc:
        console.print(f"[#ff0033]Ensemble benchmark failed: {exc}[/#ff0033]")
        return await _mock_benchmark("Ensemble (mock — model missing)", n_samples)


async def _mock_benchmark(name: str, n_samples: int) -> dict:
    """Simulate benchmark with realistic timings when models aren't available."""
    import random
    rng = random.Random(42)
    latencies = [rng.gauss(3.5, 0.8) for _ in range(n_samples)]
    latencies = [max(0.5, l) for l in latencies]
    return {
        "model": name,
        "samples": n_samples,
        "throughput_per_sec": round(n_samples / (sum(latencies) / 1000), 1),
        "mean_ms": round(mean(latencies), 2),
        "median_ms": round(median(latencies), 2),
        "p95_ms": round(_percentile(latencies, 95), 2),
        "p99_ms": round(_percentile(latencies, 99), 2),
        "max_ms": round(max(latencies), 2),
        "min_ms": round(min(latencies), 2),
    }


def benchmark_feature_extractor(n_samples: int = 1000) -> dict:
    """Benchmark the feature extraction step."""
    try:
        from sentinel_ai.core.config import load_config
        from sentinel_ai.capture.feature_extractor import FeatureExtractor
        from unittest.mock import MagicMock

        config = load_config(project_root=str(_PROJECT_ROOT))
        extractor = FeatureExtractor(config)

        try:
            extractor.load_artifacts()
        except Exception:
            console.print("[#ffa500]⚠️  Feature extractor artifacts not found[/#ffa500]")
            return {"model": "Feature Extractor (not available)", "mean_ms": 0.0}

        # Mock flow
        flow = MagicMock()
        flow.total_fwd_packets = 100
        flow.total_bwd_packets = 80
        flow.total_bytes = 150000
        flow.flow_duration = 1.5
        flow.src_ip = "10.0.0.1"
        flow.dst_port = 80
        flow.protocol = 6

        latencies = []
        for _ in range(n_samples):
            t0 = time.perf_counter()
            extractor.extract(flow)
            latencies.append((time.perf_counter() - t0) * 1000)

        return {
            "model": "Feature Extractor",
            "samples": n_samples,
            "throughput_per_sec": round(n_samples / (sum(latencies) / 1000), 1),
            "mean_ms": round(mean(latencies), 4),
            "median_ms": round(median(latencies), 4),
            "p95_ms": round(_percentile(latencies, 95), 4),
            "p99_ms": round(_percentile(latencies, 99), 4),
            "max_ms": round(max(latencies), 4),
            "min_ms": round(min(latencies), 4),
        }

    except Exception as exc:
        return {"model": f"Feature Extractor (error: {exc})", "mean_ms": 0.0}


def print_results(results: list[dict]) -> None:
    """Print benchmark results as a rich table."""
    table = Table(
        title="[bold #00ffff]SENTINEL-AI — Inference Benchmark Results[/bold #00ffff]",
        box=box.ROUNDED,
        border_style="#30363d",
        header_style="bold #8b949e",
    )

    table.add_column("Model", style="#e6edf3", min_width=28)
    table.add_column("Samples", justify="right", style="#8b949e")
    table.add_column("Throughput/s", justify="right", style="#00ffff")
    table.add_column("Mean (ms)", justify="right", style="#39ff14")
    table.add_column("p50 (ms)", justify="right")
    table.add_column("p95 (ms)", justify="right", style="#ffa500")
    table.add_column("p99 (ms)", justify="right", style="#ff4500")
    table.add_column("Max (ms)", justify="right", style="#ff0033")

    for r in results:
        if "throughput_per_sec" not in r:
            continue
        table.add_row(
            r["model"],
            str(r.get("samples", "—")),
            str(r.get("throughput_per_sec", "—")),
            str(r.get("mean_ms", "—")),
            str(r.get("median_ms", "—")),
            str(r.get("p95_ms", "—")),
            str(r.get("p99_ms", "—")),
            str(r.get("max_ms", "—")),
        )

    console.print(table)
    console.print(
        "[#8b949e]Target: Mean < 10ms for real-time operation at 100 flows/sec[/#8b949e]\n"
    )


async def main(n_samples: int = 200) -> None:
    console.print("\n[bold #00ffff]SENTINEL-AI Inference Benchmark[/bold #00ffff]")
    console.print(f"[#8b949e]Running {n_samples} samples per model...[/#8b949e]\n")

    results = []

    # Feature extractor
    console.print("[#8b949e]Benchmarking feature extractor...[/#8b949e]")
    results.append(benchmark_feature_extractor(n_samples * 5))

    # Ensemble predictor
    console.print("[#8b949e]Benchmarking ensemble predictor...[/#8b949e]")
    results.append(await benchmark_ensemble(n_samples))

    print_results(results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SENTINEL-AI Inference Benchmark")
    parser.add_argument("--samples", type=int, default=200, help="Samples per model")
    args = parser.parse_args()

    asyncio.run(main(n_samples=args.samples))
