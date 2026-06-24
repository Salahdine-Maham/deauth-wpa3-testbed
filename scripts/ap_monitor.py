#!/usr/bin/env python3
"""
ap_monitor.py — AP-side ground truth for the WPA3 CSA / SAE-flood testbed.

The victim-side runner (run_experiment.py) measures what the CLIENT sees. This
tool adds the INDEPENDENT second vantage point: the green nYOI mesh node that
runs hostapd. It SSHes into the node and samples, per interval:

  - the victim's station entry on the AP (iw station dump): presence,
    inactive_time, rx/tx bytes, signal, connected_time -> the "split-brain"
    evidence for CSA (client already evicted while the AP still lists it as
    associated with rx flat-lining and inactive_time climbing);
  - node telemetry for the SAE-flood CPU/thermal claim: /netgraph
    (cpuIdle/loadAvg/temp/voltage) + sysfs thermal_zone temp.

Nothing is installed on the node — every sample is one SSH round-trip running
read-only commands. Run it on the attacker/victim host ALONGSIDE run_experiment.py
(start both, line up timestamps afterwards).

  # confirm what the node exposes (replaces the old manual SSH recon):
  python3 ap_monitor.py --host <user>@<ap-host> --probe

  # sample the victim + node telemetry for 60s at 1 Hz:
  python3 ap_monitor.py --host <user>@<ap-host> \
      --victim a0:4f:52:27:8c:7e --ap-iface wifi1ap \
      --duration 60 -o ../results/ap_csa_gnyoi.csv

Defaults (wifi1ap, /netgraph on 127.0.0.1) come from testbed/rai6green_backup;
override per --probe output if the node differs. For authorized research only.
"""

import argparse
import csv
import re
import subprocess
import time
from datetime import datetime


# --------------------------------------------------------------------------- #
# SSH transport
# --------------------------------------------------------------------------- #
def ssh_run(host, remote_cmd, timeout=8, opts=None):
    """Run a remote command over SSH, return (rc, stdout, stderr)."""
    base = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=accept-new"]
    if opts:
        base += opts
    p = subprocess.run(base + [host, remote_cmd],
                       capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


# --------------------------------------------------------------------------- #
# Remote sampling command (ONE round-trip per sample)
# --------------------------------------------------------------------------- #
def sample_cmd(ap_iface, victim):
    """A single shell snippet emitting tagged sections we parse locally.
    Telemetry is read from /proc + sysfs (the node has no python and /netgraph
    carries only mesh topology, not CPU/temp)."""
    victim = victim.lower()
    return (
        f'echo "T=$(date +%s.%N)"; '
        f'echo "[STA]"; '
        f'iw dev {ap_iface} station get {victim} 2>/dev/null '
        f'|| iw dev {ap_iface} station dump 2>/dev/null '
        f'| awk -v m="{victim}" '
        f'\'BEGIN{{IGNORECASE=1}} /^Station/{{p=($2==m)}} p\'; '
        f'echo "[TEMP]"; '
        f'cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null; '
        f'echo "[LOAD]"; cat /proc/loadavg 2>/dev/null; '
        f'echo "[STAT]"; head -1 /proc/stat 2>/dev/null'
    )


# --------------------------------------------------------------------------- #
# Parsers
# --------------------------------------------------------------------------- #
# integer counters (connectivity + link quality -- the AP-side metrics that matter)
_STA_FIELDS = {
    "inactive_ms":   r"inactive time:\s*(\d+)\s*ms",
    "rx_bytes":      r"rx bytes:\s*(\d+)",
    "tx_bytes":      r"tx bytes:\s*(\d+)",
    "signal_dbm":    r"signal:\s*(-?\d+)",
    "connected_s":   r"connected time:\s*(\d+)\s*seconds",
    "tx_retries":    r"tx retries:\s*(\d+)",
    "tx_failed":     r"tx failed:\s*(\d+)",
}
# float link rates (Mbit/s): drop sharply when the client stops acking under CSA
_STA_FLOATS = {
    "tx_bitrate_mbps": r"tx bitrate:\s*([\d.]+)\s*MBit/s",
    "rx_bitrate_mbps": r"rx bitrate:\s*([\d.]+)\s*MBit/s",
}


def parse_station(block):
    """Extract the victim's station counters; present=False if absent from dump."""
    out = {k: None for k in _STA_FIELDS}
    out.update({k: None for k in _STA_FLOATS})
    out["present"] = "Station" in block or "inactive time:" in block
    for key, pat in _STA_FIELDS.items():
        m = re.search(pat, block, re.I)
        if m:
            out[key] = int(m.group(1))
    for key, pat in _STA_FLOATS.items():
        m = re.search(pat, block, re.I)
        if m:
            out[key] = float(m.group(1))
    return out


def parse_cpu_stat(line):
    """Parse '/proc/stat' first line -> (idle_jiffies, total_jiffies).
    cpu user nice system idle iowait irq softirq steal ..."""
    parts = line.split()
    if len(parts) < 5 or parts[0] != "cpu":
        return None
    vals = [int(x) for x in parts[1:] if x.isdigit()]
    if len(vals) < 4:
        return None
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)  # idle + iowait
    return idle, sum(vals)


def cpu_busy_pct(prev, cur):
    """%CPU busy between two (idle,total) snapshots; None if undefined."""
    if not prev or not cur:
        return None
    di = cur[0] - prev[0]
    dt = cur[1] - prev[1]
    if dt <= 0:
        return None
    return round(100.0 * (1.0 - di / dt), 1)


def parse_sample(raw):
    """Split the tagged remote output into station / temp / load / cpu sections."""
    secs = {"T": "", "STA": "", "TEMP": "", "LOAD": "", "STAT": ""}
    cur = None
    for line in raw.splitlines():
        if line.startswith("T="):
            secs["T"] = line[2:].strip()
            cur = None
            continue
        m = re.match(r"\[(STA|TEMP|LOAD|STAT)\]", line)
        if m:
            cur = m.group(1)
            continue
        if cur:
            secs[cur] += line + "\n"
    row = {"node_ts": secs["T"]}
    row.update(parse_station(secs["STA"]))
    temp = secs["TEMP"].strip()
    row["zone_temp_c"] = round(int(temp) / 1000.0, 1) if temp.isdigit() else None
    load = secs["LOAD"].split()
    row["load1"] = float(load[0]) if load else None
    row["_cpu"] = parse_cpu_stat(secs["STAT"].strip())  # raw, for delta in loop
    return row


# --------------------------------------------------------------------------- #
# Probe (replaces the old manual SSH recon)
# --------------------------------------------------------------------------- #
def probe(host, victim):
    cmd = (
        'uname -srm; python3 --version 2>&1; '
        'echo "--- iw dev ---"; iw dev | grep -E "Interface|type|ssid|channel"; '
        'echo "--- hostapd ---"; command -v hostapd_cli; ls /var/run/hostapd* 2>/dev/null; '
        'echo "--- station dump per iface ---"; '
        'for i in $(iw dev | awk "/Interface/{print \\$2}"); do '
        'echo "[$i]"; iw dev $i station dump 2>/dev/null '
        '| grep -iE "Station|inactive|rx bytes|tx bytes|signal|connected" | head; done; '
        f'echo "--- victim {victim} present? ---"; '
        f'iw dev | awk "/Interface/{{print \\$2}}" | while read i; do '
        f'iw dev $i station get {victim.lower()} 2>/dev/null && echo "  ^ on $i"; done; '
        'echo "--- thermal ---"; cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null; '
        'echo "--- netgraph ---"; curl -s -m 3 http://127.0.0.1/netgraph 2>/dev/null | head -c 400'
    )
    rc, out, err = ssh_run(host, cmd, timeout=20)
    print(out)
    if rc != 0:
        print(f"[!] ssh rc={rc}: {err.strip()}")
        print("[!] If this is auth/host-key, run once interactively: "
              f"ssh {host} true")


# --------------------------------------------------------------------------- #
# Monitor loop
# --------------------------------------------------------------------------- #
def monitor(args):
    cmd = sample_cmd(args.ap_iface, args.victim)
    rows = []
    prev_cpu = None
    t_end = time.time() + args.duration if args.duration else None
    print(f"[*] AP monitor: host={args.host} iface={args.ap_iface} "
          f"victim={args.victim} interval={args.interval}s "
          f"{'duration=%ss' % args.duration if args.duration else '(until Ctrl-C)'}")
    fail = 0
    try:
        while t_end is None or time.time() < t_end:
            t0 = time.time()
            try:
                rc, out, err = ssh_run(args.host, cmd, timeout=args.interval + 6)
            except subprocess.TimeoutExpired:
                rc, out, err = 1, "", "ssh timeout"
            if rc != 0 and not out:
                fail += 1
                # a mesh node drops SSH by fits under load -- do NOT abort on a
                # transient failure (that silently ends the capture mid-attack).
                # Record a gap row so the outage window stays visible, keep going,
                # and only give up after a LONG continuous blackout.
                rows.append({"host_ts": datetime.now().isoformat(),
                             "node_ts": "", "present": None, "ssh_fail": 1})
                if fail == 1 or fail % 10 == 0:
                    print(f"  [!] ssh sample failed (x{fail}) rc={rc}: "
                          f"{err.strip()[:70]} -- continuing")
                if fail >= 120:
                    print(f"[!] {fail} consecutive SSH failures (~{fail}s blackout) "
                          "— giving up. Re-check the node / `ssh %s true`." % args.host)
                    break
                if args.output and rows:
                    _write(args.output, rows)
                time.sleep(args.interval)
                continue
            fail = 0
            row = parse_sample(out)
            row["host_ts"] = datetime.now().isoformat()
            row["cpu_busy_pct"] = cpu_busy_pct(prev_cpu, row.get("_cpu"))
            prev_cpu = row.get("_cpu") or prev_cpu
            row.pop("_cpu", None)
            rows.append(row)
            print(f"  {row['host_ts'][11:19]} present={row['present']} "
                  f"inact={row['inactive_ms']}ms sig={row['signal_dbm']}dBm "
                  f"conn={row['connected_s']}s txbr={row['tx_bitrate_mbps']} "
                  f"retries={row['tx_retries']}")
            if args.output and rows:
                _write(args.output, rows)
            dt = args.interval - (time.time() - t0)
            if dt > 0:
                time.sleep(dt)
    except KeyboardInterrupt:
        print("\n[!] Interrupted — results saved.")
    if args.output and rows:
        _write(args.output, rows)
        print(f"[+] {len(rows)} samples -> {args.output}")
    _summarize(rows)


def _write(path, rows):
    cols = ["host_ts", "node_ts", "node_iso", "present", "inactive_ms",
            "signal_dbm", "connected_s", "rx_bytes", "tx_bytes",
            "tx_bitrate_mbps", "rx_bitrate_mbps", "tx_retries", "tx_failed",
            # CPU/temp recorded for the SAE-flood experiment only, not featured in E1
            "zone_temp_c", "load1", "cpu_busy_pct", "ssh_fail"]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def _summarize(rows):
    if not rows:
        print("[!] no samples collected.")
        return
    n = len(rows)
    present = [r for r in rows if r["present"]]
    absent = n - len(present)

    def vals(key):
        return [r[key] for r in rows if r.get(key) is not None]

    inact = vals("inactive_ms")
    sig = vals("signal_dbm")
    conn = vals("connected_s")
    retr = vals("tx_retries")
    fail = vals("tx_failed")
    txbr = vals("tx_bitrate_mbps")
    # re-associations: connected_time falling = a fresh session (CSA eviction churn)
    reassoc = 0
    prev = None
    for r in rows:
        c = r.get("connected_s")
        if c is not None:
            if prev is not None and c < prev:
                reassoc += 1
            prev = c

    print("=" * 60)
    print(f"  AP-MONITOR SUMMARY ({n} samples)  -- connectivity & link quality")
    print(f"  connectivity   : present {len(present)}/{n}, ABSENT (evicted) {absent}/{n}")
    print(f"  re-associations: {reassoc} (connected_time resets to ~0)")
    if inact:
        print(f"  inactive_time  : median={_med(inact)}ms  max={max(inact)}ms")
    if sig:
        print(f"  signal (AP)    : median={_med(sig)}dBm  min={min(sig)}dBm  max={max(sig)}dBm")
    if txbr:
        print(f"  tx bitrate     : median={_med(txbr)}Mb/s  min={min(txbr)}Mb/s")
    if retr or fail:
        print(f"  tx retries/fail: retries max={max(retr) if retr else '-'}  "
              f"failed max={max(fail) if fail else '-'}")
    print("=" * 60)


def _med(x):
    s = sorted(x)
    m = len(s) // 2
    return s[m] if len(s) % 2 else round((s[m - 1] + s[m]) / 2, 1)


# --------------------------------------------------------------------------- #
# Deferred on-node collection (survives the attacked link going down)
# --------------------------------------------------------------------------- #
import os

REMOTE_SCRIPT = "/tmp/ap_collector.sh"
REMOTE_LOG = "/tmp/ap_mon.log"
REMOTE_STOP = "/tmp/ap_mon.stop"
REMOTE_ERR = "/tmp/ap_collector.err"
_LOCAL_COLLECTOR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "node_collector.sh")


def node_start(args):
    """Push node_collector.sh and launch it DETACHED on the node, then return.
    The collector writes locally, so it keeps sampling through the link outage."""
    with open(_LOCAL_COLLECTOR) as f:
        script = f.read()
    # push the script over stdin
    base = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=accept-new", args.host,
            f"cat > {REMOTE_SCRIPT}"]
    p = subprocess.run(base, input=script, capture_output=True, text=True, timeout=15)
    if p.returncode != 0:
        raise SystemExit(f"[!] failed to push collector: {p.stderr.strip()}")
    launch = (
        f"rm -f {REMOTE_LOG} {REMOTE_STOP} {REMOTE_ERR}; chmod +x {REMOTE_SCRIPT}; "
        f"VICTIM={args.victim} IFACE={args.ap_iface} INTERVAL={int(args.interval)} "
        f"DURATION={int(args.duration)} OUT={REMOTE_LOG} STOP={REMOTE_STOP} "
        f"nohup sh {REMOTE_SCRIPT} </dev/null >{REMOTE_ERR} 2>&1 & "
        f"sleep 1; echo STARTED; head -1 {REMOTE_LOG} 2>/dev/null"
    )
    rc, out, err = ssh_run(args.host, launch, timeout=15)
    print(out.strip() or err.strip())
    if "STARTED" in out:
        print(f"[+] collector running on node (OUT={REMOTE_LOG}, "
              f"{'duration=%ds' % int(args.duration) if args.duration else 'until --node-stop'}).")
        print("    Run the attack now; then: ap_monitor.py --host %s --node-fetch -o <csv>"
              % args.host)
    else:
        print("[!] collector may not have started — check `ssh %s 'cat %s'`"
              % (args.host, REMOTE_ERR))


def node_stop(args):
    ssh_run(args.host, f"touch {REMOTE_STOP}", timeout=10)
    print(f"[+] stop flag set ({REMOTE_STOP}); collector will exit within one interval.")


def node_fetch(args):
    """Pull the node log and parse it into the same CSV schema as live mode."""
    rc, out, err = ssh_run(args.host, f"cat {REMOTE_LOG}", timeout=30)
    if rc != 0 or not out:
        raise SystemExit(f"[!] could not read {REMOTE_LOG}: {err.strip()}")
    rows = parse_node_log(out)
    print(f"[*] parsed {len(rows)} samples from node log.")
    if args.output and rows:
        _write(args.output, rows)
        print(f"[+] -> {args.output}")
    _summarize(rows)


def parse_node_log(text):
    """Parse the on-node collector log (===SAMPLE ts / [STA]/[TEMP]/[LOAD]/[STAT])."""
    rows = []
    prev_cpu = None
    blocks = re.split(r"^===SAMPLE\s+", text, flags=re.M)
    for b in blocks[1:]:
        nl = b.find("\n")
        ts = (b[:nl] if nl >= 0 else b).strip()
        body = b[nl + 1:] if nl >= 0 else ""
        if body.lstrip().startswith("==="):
            body = body.split("===", 1)[0]
        secs = {"STA": "", "TEMP": "", "LOAD": "", "STAT": ""}
        cur = None
        for line in body.splitlines():
            m = re.match(r"\[(STA|TEMP|LOAD|STAT)\]", line)
            if m:
                cur = m.group(1)
                continue
            if line.startswith("==="):
                break
            if cur:
                secs[cur] += line + "\n"
        row = {"node_ts": ts}
        try:
            row["node_iso"] = datetime.fromtimestamp(float(ts)).isoformat()
        except ValueError:
            row["node_iso"] = ""
        row.update(parse_station(secs["STA"]))
        temp = secs["TEMP"].strip()
        row["zone_temp_c"] = round(int(temp) / 1000.0, 1) if temp.isdigit() else None
        load = secs["LOAD"].split()
        row["load1"] = float(load[0]) if load else None
        cpu = parse_cpu_stat(secs["STAT"].strip())
        row["cpu_busy_pct"] = cpu_busy_pct(prev_cpu, cpu)
        prev_cpu = cpu or prev_cpu
        rows.append(row)
    return rows


def main():
    p = argparse.ArgumentParser(description="AP-side monitor for the WPA3 testbed")
    p.add_argument("--host", required=True, help="SSH target, e.g. <user>@<ap-host>")
    p.add_argument("--victim", default="a0:4f:52:27:8c:7e", help="Victim MAC to track")
    p.add_argument("--ap-iface", default="wifi1", help="hostapd AP iface on the node")
    p.add_argument("--interval", type=float, default=1.0, help="Sample period (s)")
    p.add_argument("--duration", type=float, default=0,
                   help="Total seconds (0 = until Ctrl-C / --node-stop)")
    p.add_argument("--probe", action="store_true",
                   help="Just report what the node exposes, then exit")
    p.add_argument("--node-start", action="store_true",
                   help="Deploy + launch the on-node collector (survives link loss), then exit")
    p.add_argument("--node-stop", action="store_true",
                   help="Signal the on-node collector to stop")
    p.add_argument("--node-fetch", action="store_true",
                   help="Pull + parse the on-node log into CSV")
    p.add_argument("-o", "--output", help="CSV output path")
    args = p.parse_args()

    if args.probe:
        probe(args.host, args.victim)
    elif args.node_start:
        node_start(args)
    elif args.node_stop:
        node_stop(args)
    elif args.node_fetch:
        node_fetch(args)
    else:
        monitor(args)


if __name__ == "__main__":
    main()
