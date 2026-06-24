#!/usr/bin/env python3
"""
sae_cpu_curve.py — build the SAE-flood CPU=f(rate) / temp=f(rate) curve by
correlating the flood log (sae_flood.py) with the deferred node telemetry
(node_collector.sh, pulled via ap_monitor.py --node-fetch).

sae_flood records one row per flood rate; its `timestamp` is the END of that
rate's window and `duration_s` its length, so the window is
[timestamp - duration_s, timestamp]. For each rate we take the node samples in
that window (authoritative -- the deferred collector keeps logging even if the
AP CPU saturates and SSH stalls) and report CPU / temp / load.

  python3 sae_cpu_curve.py \
      --flood ../results/sae_flood_node.csv \
      --node  ../results/sae_node.csv

For authorized research only.
"""

import argparse
import csv
import statistics as st
from datetime import datetime, timedelta


def load(path):
    with open(path) as f:
        return list(csv.DictReader(f))


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def node_time(r):
    s = r.get("node_iso") or r.get("host_ts")
    try:
        return datetime.fromisoformat(s)
    except (TypeError, ValueError):
        return None


def agg(xs, f):
    xs = [x for x in xs if x is not None]
    return round(f(xs), 1) if xs else None


def main():
    p = argparse.ArgumentParser(description="SAE-flood CPU/temp vs rate curve")
    p.add_argument("--flood", required=True, help="sae_flood.py per-rate CSV")
    p.add_argument("--node", required=True, help="node telemetry CSV (--node-fetch)")
    args = p.parse_args()

    flood = sorted(load(args.flood), key=lambda r: r["timestamp"])
    node = sorted([r for r in load(args.node) if node_time(r)], key=node_time)
    if not flood or not node:
        raise SystemExit("[!] empty flood or node CSV")

    # baseline = node samples before the first rate window opens
    first = flood[0]
    first_end = datetime.fromisoformat(first["timestamp"])
    first_start = first_end - timedelta(seconds=float(first.get("duration_s") or 0))
    base = [r for r in node if node_time(r) < first_start]
    base_cpu = agg([num(r.get("cpu_busy_pct")) for r in base], st.median)
    base_temp = agg([num(r.get("zone_temp_c")) for r in base], st.median)

    print("=" * 84)
    print(f"  SAE-FLOOD  CPU=f(rate) / temp=f(rate)   "
          f"({len(flood)} rates, {len(node)} node samples)")
    print(f"  BASELINE (idle): CPU median={base_cpu}%  temp median={base_temp}C")
    print("=" * 84)
    print(f"  {'rate':>5} {'achieved':>9} {'frames':>7} || "
          f"{'cpuMean':>7} {'cpuMax':>6} {'tempMean':>8} {'tempMax':>7} {'loadMean':>8} {'n':>3}")
    print("-" * 84)

    out_rows = []
    for fr in flood:
        end = datetime.fromisoformat(fr["timestamp"])
        start = end - timedelta(seconds=float(fr.get("duration_s") or 0))
        win = [r for r in node if start < node_time(r) <= end]
        cpu = [num(r.get("cpu_busy_pct")) for r in win]
        temp = [num(r.get("zone_temp_c")) for r in win]
        loads = [num(r.get("load1")) for r in win]
        row = {
            "target_rate_fps": fr.get("target_rate_fps"),
            "achieved_rate_fps": fr.get("achieved_rate_fps"),
            "frames_sent": fr.get("frames_sent"),
            "cpu_mean": agg(cpu, st.mean), "cpu_max": agg(cpu, max),
            "temp_mean": agg(temp, st.mean), "temp_max": agg(temp, max),
            "load_mean": agg(loads, st.mean), "n_samples": len(win),
        }
        out_rows.append(row)
        print(f"  {str(row['target_rate_fps']):>5} {str(row['achieved_rate_fps']):>9}"
              f" {str(row['frames_sent']):>7} || {str(row['cpu_mean']):>7} {str(row['cpu_max']):>6}"
              f" {str(row['temp_mean']):>8} {str(row['temp_max']):>7}"
              f" {str(row['load_mean']):>8} {row['n_samples']:>3}")

    print("-" * 84)
    cpus = [r["cpu_max"] for r in out_rows if r["cpu_max"] is not None]
    temps = [r["temp_max"] for r in out_rows if r["temp_max"] is not None]
    if cpus:
        peak = max(out_rows, key=lambda r: r["cpu_max"] or -1)
        print(f"  peak CPU {peak['cpu_max']}% at target {peak['target_rate_fps']} fps "
              f"(idle baseline {base_cpu}%)")
    if temps:
        print(f"  temp range {min(t for t in temps)}–{max(temps)}C "
              f"(idle baseline {base_temp}C)")
    print("=" * 84)


if __name__ == "__main__":
    main()
