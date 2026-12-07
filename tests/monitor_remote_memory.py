#!/usr/bin/env python3
"""Sample Linux worker RSS and NVIDIA memory separately; never stop workers.

Example:
  python3 monitor_remote_memory.py --pid-file /run/ligetron/worker.pid \
    --phase-file /run/ligetron/phase --jsonl memory.jsonl --summary memory.json

Update phase-file with a label such as preload, warmup, 30x30-run-1, or idle.
SIGTERM/SIGINT stops this monitor and writes the summary; worker PIDs are never
signalled. Process-tree RSS can double-count shared pages. GPU memory reports
CUDA allocations/reservations and is not added to host RSS.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def meminfo():
    values = {}
    for line in Path('/proc/meminfo').read_text().splitlines():
        key, raw = line.split(':', 1)
        fields = raw.split()
        values[key] = int(fields[0]) * (1024 if len(fields) > 1 and fields[1] == 'kB' else 1)
    return {
        'total_bytes': values['MemTotal'],
        'available_bytes': values['MemAvailable'],
        'used_including_cache_bytes': values['MemTotal'] - values['MemFree'],
        'swap_used_bytes': values['SwapTotal'] - values['SwapFree'],
    }


def process_tree(roots):
    processes = {}
    page = os.sysconf('SC_PAGE_SIZE')
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / 'stat').read_text()
            suffix = stat[stat.rfind(')') + 2:].split()
            ppid = int(suffix[1])
            rss = int((entry / 'statm').read_text().split()[1]) * page
            processes[int(entry.name)] = (ppid, rss)
        except (FileNotFoundError, ProcessLookupError, PermissionError, IndexError, ValueError):
            continue
    selected = set(roots) & processes.keys()
    while True:
        children = {pid for pid, (ppid, _) in processes.items() if ppid in selected}
        newer = selected | children
        if newer == selected:
            break
        selected = newer
    rows = [{'pid': pid, 'rss_bytes': processes[pid][1]} for pid in sorted(selected)]
    return {'rss_bytes': sum(p['rss_bytes'] for p in rows), 'processes': rows}


def nvidia_query(kind, fields):
    command = ['nvidia-smi', f'--query-{kind}={fields}', '--format=csv,noheader,nounits']
    output = subprocess.run(command, capture_output=True, text=True, timeout=5, check=True).stdout
    return [[part.strip() for part in row] for row in csv.reader(io.StringIO(output)) if row]


def optional_number(value, scale=1):
    try:
        return int(float(value) * scale)
    except ValueError:
        return None


def gpu_memory():
    rows = nvidia_query('gpu', 'index,uuid,name,memory.total,memory.used,memory.free,utilization.gpu')
    gpus = [{'index': int(r[0]), 'uuid': r[1], 'name': r[2],
             'total_bytes': optional_number(r[3], 1024 ** 2),
             'used_bytes': optional_number(r[4], 1024 ** 2),
             'free_bytes': optional_number(r[5], 1024 ** 2),
             'utilization_percent': optional_number(r[6])} for r in rows]
    try:
        rows = nvidia_query('compute-apps', 'gpu_uuid,pid,used_gpu_memory')
        applications = [{'gpu_uuid': r[0], 'pid': int(r[1]),
                         'used_bytes': optional_number(r[2], 1024 ** 2)} for r in rows]
    except (subprocess.SubprocessError, OSError, ValueError) as error:
        applications = [{'error': str(error)}]
    return {'devices': gpus, 'compute_processes': applications}


def phase_label(path):
    if not path:
        return 'unlabelled'
    try:
        return Path(path).read_text().strip()[:256] or 'unlabelled'
    except OSError:
        return 'unlabelled'


def root_pids(args):
    roots = set(args.pid)
    for path in args.pid_file:
        try:
            roots.add(int(Path(path).read_text().strip()))
        except (OSError, ValueError):
            pass
    return roots


def update_peak(phase, sample):
    phase['samples'] = phase.get('samples', 0) + 1
    phase['host_process_tree_peak_rss_bytes'] = max(phase.get('host_process_tree_peak_rss_bytes', 0), sample['process_tree']['rss_bytes'])
    phase['host_min_available_bytes'] = min(phase.get('host_min_available_bytes', 2 ** 64), sample['host']['available_bytes'])
    phase['host_peak_swap_used_bytes'] = max(phase.get('host_peak_swap_used_bytes', 0), sample['host']['swap_used_bytes'])
    gpu_peaks = phase.setdefault('gpus', {})
    for device in sample.get('gpu', {}).get('devices', []):
        gpu = gpu_peaks.setdefault(device['uuid'], {'index': device['index'], 'name': device['name']})
        if device['used_bytes'] is not None:
            gpu['peak_used_bytes'] = max(gpu.get('peak_used_bytes', 0), device['used_bytes'])
        if device['utilization_percent'] is not None:
            gpu['peak_utilization_percent'] = max(gpu.get('peak_utilization_percent', 0), device['utilization_percent'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pid', type=int, action='append', default=[])
    parser.add_argument('--pid-file', action='append', default=[])
    parser.add_argument('--phase-file')
    parser.add_argument('--jsonl', required=True)
    parser.add_argument('--summary', required=True)
    parser.add_argument('--interval', type=float, default=0.5)
    parser.add_argument('--duration', type=float, default=0)
    parser.add_argument('--host-only', action='store_true')
    args = parser.parse_args()
    if sys.platform != 'linux':
        parser.error('This monitor requires Linux /proc; use native measurement tools on macOS')
    if args.interval < 0.1 or args.duration < 0:
        parser.error('interval must be at least 0.1 seconds and duration cannot be negative')
    running = True

    def stop(_signal, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    summary = {'hostname': os.uname().nodename, 'interval_seconds': args.interval,
               'scope': 'Linux process-tree RSS and NVIDIA device memory reported separately',
               'phases': {}, 'overall': {}, 'errors': []}
    start = time.monotonic()
    with Path(args.jsonl).open('x') as output:
        while running and (args.duration == 0 or time.monotonic() - start < args.duration):
            iteration = time.monotonic()
            sample = {'unix_time': time.time(), 'elapsed_seconds': iteration - start,
                      'phase': phase_label(args.phase_file), 'host': meminfo(),
                      'process_tree': process_tree(root_pids(args))}
            if not args.host_only:
                try:
                    sample['gpu'] = gpu_memory()
                except (subprocess.SubprocessError, OSError, ValueError) as error:
                    sample['gpu_error'] = str(error)
                    if str(error) not in summary['errors']:
                        summary['errors'].append(str(error))
            update_peak(summary['overall'], sample)
            update_peak(summary['phases'].setdefault(sample['phase'], {}), sample)
            output.write(json.dumps(sample, separators=(',', ':')) + '\n')
            output.flush()
            remaining = args.interval - (time.monotonic() - iteration)
            if remaining > 0 and running:
                time.sleep(remaining)
    summary['wall_seconds'] = time.monotonic() - start
    Path(args.summary).write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps({'success': not summary['errors'], 'summary': args.summary,
                      'samples': summary['overall'].get('samples', 0)}))


if __name__ == '__main__':
    main()
