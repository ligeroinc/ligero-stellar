#!/usr/bin/env python3
"""Run one benchmark command with process-tree RSS monitoring and a memory guard."""
import argparse
import ctypes
import json
import math
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time


class MonitorError(RuntimeError):
    pass


class StopRequested(BaseException):
    def __init__(self, signum):
        self.signum = signum


def process_snapshot():
    """Record a start-time identity so stale tracked PIDs are not reused."""
    try:
        data = subprocess.check_output(
            ["/bin/ps", "-axo", "pid=,ppid=,rss=,stat=,lstart="],
            text=True, stderr=subprocess.PIPE, timeout=5)
        rows = {}
        for line in data.splitlines():
            if not line.strip():
                continue
            pid, parent, rss, state, started = line.split(None, 4)
            rows[int(pid)] = (int(parent), int(rss) * 1024, started.strip(), state)
        return rows
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        raise MonitorError(f"process RSS monitoring failed: {error}") from error


class RusageInfoV4(ctypes.Structure):
    # Exact RUSAGE_INFO_V4 ABI from Darwin sys/resource.h. Byte counts include
    # compressed/swapped accounting through phys_footprint, unlike resident RSS.
    _fields_ = [("ri_uuid", ctypes.c_uint8 * 16)] + [
        (name, ctypes.c_uint64) for name in (
            'ri_user_time',
            'ri_system_time',
            'ri_pkg_idle_wkups',
            'ri_interrupt_wkups',
            'ri_pageins',
            'ri_wired_size',
            'ri_resident_size',
            'ri_phys_footprint',
            'ri_proc_start_abstime',
            'ri_proc_exit_abstime',
            'ri_child_user_time',
            'ri_child_system_time',
            'ri_child_pkg_idle_wkups',
            'ri_child_interrupt_wkups',
            'ri_child_pageins',
            'ri_child_elapsed_abstime',
            'ri_diskio_bytesread',
            'ri_diskio_byteswritten',
            'ri_cpu_time_qos_default',
            'ri_cpu_time_qos_maintenance',
            'ri_cpu_time_qos_background',
            'ri_cpu_time_qos_utility',
            'ri_cpu_time_qos_legacy',
            'ri_cpu_time_qos_user_initiated',
            'ri_cpu_time_qos_user_interactive',
            'ri_billed_system_time',
            'ri_serviced_system_time',
            'ri_logical_writes',
            'ri_lifetime_max_phys_footprint',
            'ri_instructions',
            'ri_cycles',
            'ri_billed_energy',
            'ri_serviced_energy',
            'ri_interval_max_phys_footprint',
            'ri_runnable_time',
        )]


class PhysicalFootprints:
    def __init__(self):
        self.function = None
        self.errors = []
        self.per_process = {}
        self.peak_combined = None
        self.complete_samples = 0
        self.partial_samples = 0
        try:
            if sys.platform != "darwin":
                raise OSError("proc_pid_rusage physical footprint is only available on macOS")
            self.library = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
            self.function = self.library.proc_pid_rusage
            self.function.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
            self.function.restype = ctypes.c_int
        except (OSError, AttributeError) as error:
            self.record_error(str(error))

    def record_error(self, message):
        if message not in self.errors:
            self.errors.append(message)

    def read(self, pid):
        if self.function is None:
            return None
        value = RusageInfoV4()
        ctypes.set_errno(0)
        if self.function(pid, 4, ctypes.byref(value)) != 0:
            code = ctypes.get_errno()
            # Exiting between ps and libproc is expected, but still marks this
            # sample partial rather than silently counting an unavailable PID.
            self.record_error(f"proc_pid_rusage({pid}, V4): {os.strerror(code)} (errno {code})")
            return None
        return value

    def sample(self, pids):
        if self.function is None:
            return None
        total, successful = 0, 0
        for pid in pids:
            value = self.read(pid)
            if value is None:
                continue
            successful += 1
            footprint = int(value.ri_phys_footprint)
            total += footprint
            identity = (pid, int(value.ri_proc_start_abstime))
            entry = self.per_process.setdefault(identity, {
                "pid": pid, "proc_start_abstime": identity[1],
                "sampled_max_phys_footprint_bytes": 0,
                "lifetime_max_phys_footprint_bytes": 0})
            entry["sampled_max_phys_footprint_bytes"] = max(entry["sampled_max_phys_footprint_bytes"], footprint)
            entry["lifetime_max_phys_footprint_bytes"] = max(entry["lifetime_max_phys_footprint_bytes"], int(value.ri_lifetime_max_phys_footprint))
        if successful == len(pids):
            self.complete_samples += 1
        else:
            self.partial_samples += 1
        if successful:
            self.peak_combined = max(self.peak_combined or 0, total)
            return total
        return None

    def report(self):
        return {
            "physical_footprint_source": "macOS proc_pid_rusage RUSAGE_INFO_V4",
            "physical_footprint_available": self.function is not None,
            "sampled_process_tree_peak_phys_footprint_bytes": self.peak_combined,
            "physical_footprint_complete_samples": self.complete_samples,
            "physical_footprint_partial_samples": self.partial_samples,
            "physical_footprint_sampling_errors": self.errors,
            # These lifetime peaks may occur at DIFFERENT times. Never sum them
            # or label their sum a simultaneous process-tree peak.
            "per_process_physical_footprint": list(self.per_process.values()),
            "physical_footprint_accounting": "Combined peaks sum current footprints in each sampling pass; per-PID lifetime peaks are separate and are never summed."}


class ProcessTree:
    """Track this child and its descendants, including reparented/session children."""
    def __init__(self, process):
        self.process = process
        self.identities = {}

    def observe(self, rows):
        root = self.process.pid
        # poll() first reaps an exited root rather than adopting a reused PID.
        if self.process.poll() is None and root in rows:
            self.identities.setdefault(root, rows[root][2])
        live = {pid for pid, identity in self.identities.items()
                if pid in rows and rows[pid][2] == identity and not rows[pid][3].startswith("Z")}
        while True:
            added = {pid for pid, row in rows.items() if row[0] in live and not row[3].startswith("Z")}
            added -= live
            if not added:
                break
            for pid in added:
                self.identities[pid] = rows[pid][2]
            live.update(added)
        return live

    def sample(self, footprints=None):
        rows = process_snapshot()
        live = self.observe(rows)
        rss = sum(rows[pid][1] for pid in live)
        footprint = footprints.sample(live) if footprints is not None else None
        return rss, footprint

    def cleanup(self, errors, grace=3):
        """Signal only observed task processes, regardless of their process group.

        Refresh identities before each signal round; a detached child remains
        tracked even after its parent exits. If ps is unavailable, safely stop
        the direct Popen child and report that descendant cleanup is unconfirmed.
        """
        deadline = time.monotonic() + grace
        remaining = []
        for sig in (signal.SIGTERM, signal.SIGKILL):
            while True:
                try:
                    rows = process_snapshot()
                    live = self.observe(rows)
                except MonitorError as error:
                    errors.append(str(error))
                    if self.process.poll() is None:
                        try:
                            self.process.send_signal(sig)
                        except ProcessLookupError:
                            pass
                    errors.append("Descendant cleanup could not be confirmed because ps was unavailable")
                    # A transient monitoring error should not prevent a retry.
                    live = set()
                    remaining = sorted(self.identities)
                    if sig == signal.SIGTERM:
                        break
                    return remaining
                # Stop the root first so it cannot launch more work while its
                # existing descendants receive the same signal.
                ordered = sorted(live, key=lambda pid: (pid != self.process.pid, pid))
                remaining = ordered
                for pid in ordered:
                    try:
                        os.kill(pid, sig)
                    except ProcessLookupError:
                        pass
                    except PermissionError as error:
                        errors.append(f"Cannot signal tracked process {pid}: {error}")
                if not live:
                    return []
                if sig == signal.SIGTERM and time.monotonic() < deadline:
                    time.sleep(.1)
                    continue
                break
            # Leave a short window for SIGKILL and process reaping, then report
            # any still-visible tracked entries instead of hanging indefinitely.
            if sig == signal.SIGKILL:
                time.sleep(.1)
                try:
                    rows = process_snapshot()
                    return sorted(self.observe(rows))
                except MonitorError as error:
                    errors.append(str(error))
        return remaining


def write_report(path, result):
    partial = path.with_name(path.name + ".partial")
    partial.write_text(json.dumps(result, indent=2) + "\n")
    partial.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--limit-gib", type=float, default=40)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command and args.command[0] == "--" else args.command
    if not command:
        parser.error("missing command")
    if not math.isfinite(args.limit_gib) or args.limit_gib <= 0:
        parser.error("--limit-gib must be a positive finite number")
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.log.parent.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    peak, guarded, interrupted, rc = 0, False, None, None
    error = None
    cleanup_errors, remaining = [], []
    process = tree = None
    footprints = PhysicalFootprints()
    guard_peak = 0
    previous = {}

    def stop(signum, _frame):
        raise StopRequested(signum)

    for sig in (signal.SIGINT, signal.SIGTERM):
        previous[sig] = signal.signal(sig, stop)
    try:
        with args.log.open("w") as log:
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                       start_new_session=True)
            tree = ProcessTree(process)
            while process.poll() is None:
                rss, footprint = tree.sample(footprints)
                peak = max(peak, rss)
                guard_peak = max(guard_peak, rss, footprint or 0)
                if guard_peak > args.limit_gib * 2**30:
                    guarded = True
                    break
                time.sleep(.25)
            if not guarded:
                rc = process.wait()
    except StopRequested as stopped:
        interrupted = stopped.signum
    except (MonitorError, OSError, subprocess.SubprocessError) as caught:
        error = str(caught)
    finally:
        # A second interruption must not bypass cleanup/report creation.
        for sig in previous:
            signal.signal(sig, signal.SIG_IGN)
        if tree is not None:
            remaining = tree.cleanup(cleanup_errors)
        if process is not None:
            try:
                rc = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cleanup_errors.append("Direct child did not exit after cleanup")
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        multiplier = 1 if sys.platform == "darwin" else 1024
        result = {
            "command": command, "returncode": rc,
            "wall_seconds": time.monotonic() - start,
            "process_peak_rss_bytes": int(usage.ru_maxrss * multiplier),
            "sampled_process_tree_peak_rss_bytes": peak,
            "rss_sampling_interval_seconds": .25,
            "memory_guard_gib": args.limit_gib, "memory_guard_triggered": guarded,
            "memory_guard_peak_bytes": guard_peak,
            "memory_guard_basis": "max(combined resident RSS, combined current physical footprint)",
            "interrupted_signal": interrupted, "monitor_or_launch_error": error,
            "cleanup_errors": cleanup_errors, "remaining_tracked_pids": remaining,
            "gomaxprocs": os.getenv("GOMAXPROCS"), "gomemlimit": os.getenv("GOMEMLIMIT")}
        result.update(footprints.report())
        try:
            write_report(args.report, result)
        finally:
            print(json.dumps(result), flush=True)
            for sig, handler in previous.items():
                signal.signal(sig, handler)
    if interrupted is not None:
        raise SystemExit(128 + interrupted)
    if guarded or error or cleanup_errors or remaining or rc is None:
        raise SystemExit(1)
    raise SystemExit(rc if rc >= 0 else 1)


if __name__ == "__main__":
    main()
