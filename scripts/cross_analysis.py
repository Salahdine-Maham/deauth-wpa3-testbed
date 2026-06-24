#!/usr/bin/env python3
"""
cross_analysis.py — align the client-side (run_experiment.py) and AP-side
(ap_monitor.py node_iso) CSVs and emit a per-trial client<->AP cross-reference
for the CSA E1 experiment.

Both clocks are ~synced (the node's `date` and the host agree to ~1s in
practice -- verified: a client outage and the AP eviction window line up to the
second). For each client trial the AP window is the slot between the previous
trial's end-timestamp and this trial's end-timestamp (~one trial period), which
contains that trial's injection + recovery. We summarise the AP link state in
that slot and contrast it with the pre-attack baseline.

  python3 cross_analysis.py \
      --client ../results/csa_gnyoi_wpa3sae.csv \
      --ap ../results/ap_csa_node.csv

For authorized research only.
"""

import argparse
import csv
import statistics as st
from datetime import datetime


def load(path):
    with open(path) as f:
        return list(csv.DictReader(f))


def ts(s):
    try:
        return datetime.fromisoformat(s)
    except (TypeError, ValueError):
        return None


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def boolean(v):
    return str(v).strip().lower() == "true"


def ap_time(row):
    return ts(row.get("node_iso") or row.get("host_ts"))


def med(xs):
    xs = [x for x in xs if x is not None]
    return round(st.median(xs), 1) if xs else None


def window_stats(samples):
    """AP link state over a set of samples (one trial's slot)."""
    n = len(samples)
    present = sum(1 for r in samples if boolean(r.get("present")))
    absent = sum(1 for r in samples if str(r.get("present")).lower() == "false")
    sig = [num(r.get("signal_dbm")) for r in samples]
    txbr = [num(r.get("tx_bitrate_mbps")) for r in samples]
    inact = [num(r.get("inactive_ms")) for r in samples]
    conn = [num(r.get("connected_s")) for r in samples]
    # re-associations: connected_time falling within the window
    reassoc, prev = 0, None
    for c in conn:
        if c is not None:
            if prev is not None and c < prev:
                reassoc += 1
            prev = c
    sig = [x for x in sig if x is not None]
    txbr = [x for x in txbr if x is not None]
    inact = [x for x in inact if x is not None]
    return {
        "n": n, "present": present, "absent": absent,
        "evicted": absent > 0,
        "min_sig": min(sig) if sig else None,
        "min_txbr": min(txbr) if txbr else None,
        "max_inact": max(inact) if inact else None,
        "reassoc": reassoc,
    }


def main():
    p = argparse.ArgumentParser(description="Cross-reference client and AP CSVs")
    p.add_argument("--client", required=True, help="run_experiment.py per-trial CSV")
    p.add_argument("--ap", required=True, help="ap_monitor.py node CSV")
    p.add_argument("--period", type=float, default=20.0,
                   help="Fallback trial period (s) for the first trial's window")
    args = p.parse_args()

    trials = sorted(load(args.client), key=lambda r: r["timestamp"])
    ap = sorted([r for r in load(args.ap) if ap_time(r)], key=ap_time)
    if not trials or not ap:
        raise SystemExit("[!] empty client or AP CSV")

    # baseline = AP samples before the first trial's window opens
    t0 = ts(trials[0]["timestamp"])
    first_start = t0.timestamp() - args.period
    base = [r for r in ap if ap_time(r).timestamp() < first_start]
    bstat = window_stats(base) if base else None

    print("=" * 96)
    print(f"  CSA E1 cross-reference  ({len(trials)} trials, {len(ap)} AP samples)")
    if bstat:
        print(f"  BASELINE (pre-attack, {bstat['n']} samples): "
              f"signal med={med([num(r.get('signal_dbm')) for r in base])}dBm  "
              f"tx_bitrate med={med([num(r.get('tx_bitrate_mbps')) for r in base])}Mb/s  "
              f"present {bstat['present']}/{bstat['n']}")
    print("=" * 96)
    hdr = (f"{'tr':>2} | {'CLIENT react/disc':>17} {'ttd':>6} {'outage':>7} {'down%':>6}"
           f" || {'AP evict':>8} {'absent':>7} {'minSig':>7} {'minTxBr':>8}"
           f" {'maxInact':>8} {'reAsc':>5}")
    print(hdr)
    print("-" * 96)

    rows_out = []
    confirm = 0
    disc_n = 0
    min_txbrs, min_sigs = [], []
    for i, tr in enumerate(trials):
        end = ts(tr["timestamp"])
        start = ts(trials[i - 1]["timestamp"]) if i > 0 else \
            datetime.fromtimestamp(end.timestamp() - args.period)
        win = [r for r in ap if start < ap_time(r) <= end]
        s = window_stats(win)
        react = boolean(tr["reacted"])
        disc = boolean(tr["disconnected"])
        ttd = tr.get("time_to_disconnect_s") or ""
        outage = tr.get("longest_outage_s") or ""
        downp = tr.get("service_down_pct") or ""
        if disc:
            disc_n += 1
            if s["evicted"]:
                confirm += 1
        if s["min_txbr"] is not None:
            min_txbrs.append(s["min_txbr"])
        if s["min_sig"] is not None:
            min_sigs.append(s["min_sig"])
        print(f"{tr['trial']:>2} | {('Y' if react else 'n')+'/'+('Y' if disc else 'n'):>17}"
              f" {ttd:>6} {outage:>7} {downp:>6}"
              f" || {('YES' if s['evicted'] else 'no'):>8} {str(s['absent'])+'/'+str(s['n']):>7}"
              f" {str(s['min_sig'] or '-'):>7} {str(s['min_txbr'] or '-'):>8}"
              f" {str(s['max_inact'] or '-'):>8} {s['reassoc']:>5}")
        rows_out.append((tr, s))

    print("-" * 96)
    print("  CORRELATION:")
    print(f"   - client TRUE-disconnect trials with an AP eviction (present=False): "
          f"{confirm}/{disc_n}")
    if min_txbrs:
        print(f"   - tx_bitrate during attack: min reached {min(min_txbrs)}Mb/s, "
              f"median-of-per-trial-minima {med(min_txbrs)}Mb/s"
              + (f"  (baseline med {med([num(r.get('tx_bitrate_mbps')) for r in base])}Mb/s)"
                 if base else ""))
    if min_sigs:
        print(f"   - signal during attack: worst {min(min_sigs)}dBm, "
              f"median-of-per-trial-minima {med(min_sigs)}dBm"
              + (f"  (baseline med {med([num(r.get('signal_dbm')) for r in base])}dBm)"
                 if base else ""))
    print("=" * 96)


if __name__ == "__main__":
    main()
