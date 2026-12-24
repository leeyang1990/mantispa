"""Optional Linux host-side implementation of the single snapshot command."""
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time


def collect(nic):
    if nic == 'lo' or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', nic):
        raise ValueError
    stats = Path('/sys/class/net') / nic / 'statistics'
    mem = {pieces[0]: int(pieces[1]) for pieces in
           (line.split() for line in Path('/proc/meminfo').read_text().splitlines())}
    cpu = list(map(int, Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    root = shutil.disk_usage('/')
    return dict(boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                nic=nic, bits=64, uptime=int(float(Path('/proc/uptime').read_text().split()[0])),
                rx=int((stats/'rx_bytes').read_text()), tx=int((stats/'tx_bytes').read_text()),
                ticks=sum(cpu), idle=cpu[3]+cpu[4],
                mem=100*(1-mem['MemAvailable:']/mem['MemTotal:']),
                disk=100*root.used/root.total, at=int(time.time()),
                cpu_cores=os.cpu_count() or 1, load=os.getloadavg()[0],
                disk_total=root.total, mem_total=mem['MemTotal:']*1024)


if __name__ == '__main__':
    print(json.dumps(collect(sys.argv[1])))
