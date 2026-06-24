#!/bin/sh
# node_collector.sh — runs LOCALLY on the green nYOI mesh node.
#
# Samples the victim's station entry + node telemetry into a local file. Because
# it runs ON the node and writes to local disk, it KEEPS COLLECTING even while
# the attacked Wi-Fi link is down -- unlike SSH polling, whose transport rides
# the very link under attack. Started detached (nohup) before the attack and the
# log is pulled back afterwards. Written in POSIX/busybox sh on purpose: the node
# DOES ship a python (at /var/persistent-data/python/usr/bin/python3 via the
# pyrun.sh wrapper, not in PATH) but shell keeps this collector dependency-free.
#
# Config via environment:
#   VICTIM   victim MAC to track (required)
#   IFACE    hostapd AP iface           (default wifi1)
#   INTERVAL sample period seconds      (default 1)
#   DURATION total seconds, 0=until STOP (default 0)
#   OUT      output log path            (default /tmp/ap_mon.log)
#   STOP     stop-flag file             (default /tmp/ap_mon.stop)
#
# For authorized research on your own equipment only.

: "${VICTIM:?set VICTIM=<mac>}"
: "${IFACE:=wifi1}"
: "${INTERVAL:=1}"
: "${DURATION:=0}"
: "${OUT:=/tmp/ap_mon.log}"
: "${STOP:=/tmp/ap_mon.stop}"

start=$(date +%s)
: > "$OUT"
echo "===META victim=$VICTIM iface=$IFACE interval=$INTERVAL duration=$DURATION start=$(date +%s.%N)" >> "$OUT"

while :; do
    now=$(date +%s)
    [ "$DURATION" -gt 0 ] && [ $((now - start)) -ge "$DURATION" ] && break
    [ -f "$STOP" ] && break
    {
        echo "===SAMPLE $(date +%s.%N)"
        echo "[STA]"
        iw dev "$IFACE" station get "$VICTIM" 2>/dev/null
        echo "[TEMP]"
        cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null
        echo "[LOAD]"
        cat /proc/loadavg 2>/dev/null
        echo "[STAT]"
        head -n 1 /proc/stat 2>/dev/null
    } >> "$OUT"
    sleep "$INTERVAL"
done

echo "===DONE $(date +%s.%N)" >> "$OUT"
