"""CPU and memory of the running flagmand over a period.

    sudo python3 measure.py SECONDS LABEL

Prints the share of one CPU core used, the current memory (RSS), the peak
seen during the period, and the peak since flagmand started (VmHWM).
"""
import os
import subprocess
import sys
import time

secs, label = float(sys.argv[1]), sys.argv[2]
pid = int(subprocess.check_output(["pgrep", "-xo", "flagmand"]).split()[0])
tick = os.sysconf("SC_CLK_TCK")


def cpu_seconds():
    fields = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / tick


def memory_mib():
    values = {}
    for line in open(f"/proc/{pid}/status"):
        if line.startswith(("VmRSS", "VmHWM")):
            values[line.split(":")[0]] = int(line.split()[1]) // 1024
    return values["VmRSS"], values["VmHWM"]


c0, t0, peak = cpu_seconds(), time.time(), 0
while time.time() - t0 < secs:
    time.sleep(1)
    peak = max(peak, memory_mib()[0])
c1, t1 = cpu_seconds(), time.time()
rss, hwm = memory_mib()
print(f"{label}: cpu {100 * (c1 - c0) / (t1 - t0):.1f}% of one core over {t1 - t0:.0f}s, "
      f"rss {rss} MiB (peak in window {peak}, since start {hwm})")
