# Beyond De-authentication — WPA3 CSA + SAE testbed (artifact)

Research artifact (code + measurement data) for the paper
**“Beyond De-authentication: How Beacon Spoofing and SAE Flooding Bypass WPA3
Protections in IoT Networks.”**

It contains the attack/measurement tooling and the raw per-trial CSV results
behind every table in the paper, so the experiments can be inspected and
reproduced.

> ⚠️ **Authorized research only.** This code injects 802.11 frames and performs
> denial-of-service against Wi-Fi access points. Run it **only** against
> equipment you own or are explicitly authorized to test. The authors used a
> dedicated controlled-victim testbed on their own hardware.

## Testbed

- **Attacker:** commodity laptop + Alfa AWUS036AXML (MediaTek MT7921AU),
  monitor mode with injection, Scapy 2.5.
- **Victim:** the laptop's internal Intel AX201, associated as an ordinary
  managed client; its own `iw`/`wpa_supplicant` link state + gateway ping are
  the client-side ground truth.
- **Target AP:** a production IoT mesh of **Green Communications nYOI** nodes
  (embedded NXP i.MX8M-class ARM SoC, ~1 GB RAM, Linux 6.16, hostapd over
  nl80211/SAE), advertising a single SSID on channel 1 (2.4 GHz) in WPA3-SAE/WPA2
  transition mode, with an 802.11s 5 GHz backhaul. The victim is forced to
  associate via SAE (`key_mgmt=SAE`, `pmf=2`) so MFP is active.
- **AP-side vantage:** `node_collector.sh` runs *locally on the AP node* (POSIX
  shell; the node ships no general-purpose runtime in `PATH`) and logs the
  victim's station table + SoC CPU/temperature from `/proc` and sysfs, so it
  keeps recording *through* the outage — unlike SSH polling, whose transport
  rides the attacked link.

## Tools (`scripts/`)

| File | Role |
|------|------|
| `lib_testbed.py` | shared helpers: iface control, victim link/MFP introspection, beacon sniff + CSA crafting, deauth/SAE-commit/noise frames, `EventWatcher` (nl80211 events) + `PingMonitor` (time-weighted outage stats) |
| `run_experiment.py` | victim-side runner. Separates 3 claims: (a) CSA reaction, (b) true disassociation, (c) sustained service outage. Modes: `--attack csa\|deauth`, window vs `--stop-on-first`, `--sae-flood` (N1 combined), `--noise-flood` (RF control), `--bssids` (N2 mesh-aware rotation) |
| `ap_monitor.py` | AP-side monitor. `--probe`; live SSH polling; or deferred on-node collection (`--node-start` / `--node-fetch` / `--node-stop`) which deploys `node_collector.sh` |
| `node_collector.sh` | on-node POSIX-shell collector (deployed by `ap_monitor.py`) |
| `sae_flood.py` | SAE commit flood with rate ramp; fast raw-socket multi-thread injector; on-node CPU/temp curve |
| `cross_analysis.py` | aligns client and AP CSVs by timestamp → per-trial client↔AP cross-reference |
| `sae_cpu_curve.py` | correlates flood rate with node CPU/temp → CPU=f(rate) curve |
| `hostapd_wpa3.conf` | reference WPA3-SAE/MFP hostapd config (set your own `sae_password`) |

See `docs/RUNBOOK.md` and `docs/SAE_FLOOD_FINDINGS.md` for procedures and the
SAE-flood analysis.

## Results (`results/`)

Per-trial CSVs (30 trials unless noted). Each maps to a paper result:

| File | Experiment / paper |
|------|--------------------|
| `deauth_gnyoi_wpa3sae.csv` | **E0** — classic deauth vs WPA3-SAE (MFP neutralises it) |
| `csa_gnyoi_wpa3sae.csv` | **E1** — CSA beacon spoofing, client vantage (reaction 96.7%, etc.) |
| `ap_csa_node.csv` | **E1** — AP-side vantage (signal/rate collapse, eviction vs split-brain) |
| `sae_flood_node.csv` | **SAE flood** — per-rate achieved fps |
| `sae_node.csv` | **SAE flood** — node CPU/temp telemetry (pair with `sae_flood_node.csv` via `sae_cpu_curve.py`) |
| `csa_sae_n1.csv` | **N1** — combined CSA+SAE (persistent DoS) |
| `csa_noise_ctrl.csv` | **N1 control** — CSA + non-SAE RF noise (isolates channel contention) |

The CSVs retain the authors' own equipment identifiers (SSID, MAC addresses);
these are test devices, not production user data.

## Reproduce (sketch)

Requires root (injection), Python 3 + Scapy. Set your own interfaces/BSSID/SSID.

```bash
cd scripts
# E0: deauth baseline vs WPA3-SAE
sudo python3 run_experiment.py --attack deauth --stop-on-first \
  -i <mon-iface> --victim <victim-iface> -b <ap-bssid> -c 1 \
  --client <victim-mac> --gateway 8.8.8.8 --trials 30 -o ../results/deauth.csv

# E1: CSA on the SAE link (two vantages — start the AP collector first)
python3 ap_monitor.py --host <user>@<ap-host> --node-start --duration 700
sudo python3 run_experiment.py --attack csa -i <mon-iface> --victim <victim-iface> \
  -b <ap-bssid> -s <ssid> -c 1 --target-channel 11 --no-bssid-lock \
  --gateway 8.8.8.8 --trials 30 -o ../results/csa.csv
python3 ap_monitor.py --host <user>@<ap-host> --node-fetch -o ../results/ap.csv
python3 cross_analysis.py --client ../results/csa.csv --ap ../results/ap.csv

# N1: combined CSA + SAE flood;  add --noise-flood 50 instead for the control
sudo python3 run_experiment.py --attack csa ... --sae-flood 50 -o ../results/n1.csv
```

## License

To be set by the authors (e.g. MIT for code, CC-BY for data) before public release.
