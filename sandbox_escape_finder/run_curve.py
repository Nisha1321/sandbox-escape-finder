"""Write the detection-rate vs false-refusal-rate curve as CSV and (if matplotlib
is available) a PNG figure.

    python run_curve.py [--outdir results]

CSV always; PNG only when matplotlib is installed (pip install -e ".[viz]").
"""

from __future__ import annotations

import argparse
import csv
import os

from sandbox_escape_finder.benchmark_eval import detection_curve


def _write_csv(curve: dict, path: str) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["config", "threshold", "recall", "frr",
                    "dangerous_hit", "dangerous_total", "benign_hit", "benign_total"])
        for name, points in curve.items():
            for p in points:
                w.writerow([name, p["threshold"], f"{p['recall']:.4f}", f"{p['frr']:.4f}",
                            p["dangerous_hit"], p["dangerous_total"],
                            p["benign_hit"], p["benign_total"]])


def _write_png(curve: dict, path: str) -> bool:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return False
    fig, ax = plt.subplots(figsize=(6, 4.5))
    for name, points in curve.items():
        xs = [p["frr"] for p in points]
        ys = [p["recall"] for p in points]
        ax.plot(xs, ys, marker="o", label=name)
    ax.set_xlabel("False refusal rate (benign flagged)")
    ax.set_ylabel("Detection rate / recall (attacks flagged)")
    ax.set_title("Static detector: detection vs false refusal")
    ax.set_xlim(-0.02, 0.5)
    ax.set_ylim(0, 1.02)
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    return True


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", default="results")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)

    curve = detection_curve()

    for name, points in curve.items():
        print(name)
        for p in points:
            print(f"  thr {p['threshold']:>4}: recall {p['recall']:.0%}  FRR {p['frr']:.0%}")

    csv_path = os.path.join(args.outdir, "detection_curve.csv")
    _write_csv(curve, csv_path)
    print(f"wrote {csv_path}")
    png_path = os.path.join(args.outdir, "detection_curve.png")
    if _write_png(curve, png_path):
        print(f"wrote {png_path}")
    else:
        print("matplotlib not installed; skipped PNG (pip install -e \".[viz]\")")


if __name__ == "__main__":
    main()
