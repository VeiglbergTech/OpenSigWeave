#!/usr/bin/env python3
"""Resource-bounded, synthetic, standalone-Lua OpenSigWeave MIME baseline.

This is NOT a native Rspamd 4.2.3, DKIM, Mailcow, or Milter benchmark.
Never use customer messages: fixtures are generated inside child processes.
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import platform
import resource
import shutil
import signal
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "tests" / "rspamd_mime_bench_case.lua"
SIGNATURE_CASE = ROOT / "tests" / "rspamd_signature_bench_case.lua"
VIRTUAL_CASE = ROOT / "tests" / "rspamd_phase06_virtual_case.lua"
PHASE06_REAL_MODES = ("phase06_cid_chunks", "phase06_mime_view", "phase06_mime_cid_view")
PHASE06_VIRTUAL_MODES = ("phase06_virtual_cid", "phase06_virtual_mime")
MIME_MODES = ("mime", "cid_chunks", "cid_string", "mime_cid", "mime_view", "mime_cid_view")
SIGNATURE_MODES = ("signature_plain", "signature_html", "signature_reply")
MODES = MIME_MODES + SIGNATURE_MODES + PHASE06_REAL_MODES + PHASE06_VIRTUAL_MODES
FULL_SIZES = (1, 10, 15, 25, 50, 75, 95, 100)
FULL_CONCURRENCY = (1, 2, 5, 10)
MIB = 1024 * 1024


def integers(value: str, *, minimum: int, maximum: int) -> list[int]:
    """Strict, ordered, deduplicated comma-delimited positive integers."""
    result = []
    for token in value.split(","):
        if not token or token.strip() != token or not token.isdecimal():
            raise ValueError(f"invalid integer list: {value!r}")
        number = int(token)
        if not minimum <= number <= maximum:
            raise ValueError(f"outside supported range [{minimum}, {maximum}]: {number}")
        if number not in result:
            result.append(number)
    return result


def percentile(values: list[float], percentile_value: float) -> float | None:
    if not values:
        return None
    samples = sorted(values)
    position = (len(samples) - 1) * percentile_value
    lower = math.floor(position)
    upper = math.ceil(position)
    return samples[lower] + (samples[upper] - samples[lower]) * (position - lower)


def resident_kib(pid: int) -> int:
    """Best-effort sampled resident size; /proc may vanish between reads."""
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0


def parse_child_output(stdout: bytes) -> dict[str, str]:
    if len(stdout) > 2048:
        raise ValueError("unexpected child output size")
    fields = {}
    for line in stdout.decode("ascii", "strict").splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in {
            "status", "input_bytes", "output_bytes", "changed",
            "lua_heap_kib", "reason",
        } or key in fields:
            raise ValueError("unexpected child output format")
        fields[key] = value
    expected = {"status", "input_bytes", "output_bytes", "changed",
                "lua_heap_kib", "reason"}
    if set(fields) != expected or fields["status"] not in {"success", "rejected"}:
        raise ValueError("incomplete or invalid child output")
    return fields


def run_batch(
    lua: str, case: str, size_mib: int, workers: int, timeout: float,
    address_space_mib: int,
) -> dict:
    def limits() -> None:
        cap = address_space_mib * MIB
        resource.setrlimit(resource.RLIMIT_AS, (cap, cap))

    started = time.monotonic()
    jobs = {}
    # Do not use shell, inherited credentials, untrusted inputs, or real mail.
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "LANG": "C", "LC_ALL": "C"}
    for index in range(workers):
        proc = subprocess.Popen(
            [lua, str(VIRTUAL_CASE if case in PHASE06_VIRTUAL_MODES else
              SIGNATURE_CASE if case in SIGNATURE_MODES else CASE),
             case, str(size_mib * MIB)],
            cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, preexec_fn=limits, close_fds=True,
        )
        jobs[proc.pid] = {"proc": proc, "started": time.monotonic(), "index": index}
    outcomes = []
    sampled_aggregate_rss_peak_kib = 0
    while jobs:
        sampled_aggregate_rss_peak_kib = max(
            sampled_aggregate_rss_peak_kib, sum(resident_kib(pid) for pid in jobs)
        )
        for pid, job in list(jobs.items()):
            proc = job["proc"]
            timed_out = time.monotonic() - job["started"] >= timeout
            if timed_out:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            try:
                reaped_pid, wait_status, usage = os.wait4(pid, os.WNOHANG)
            except ChildProcessError:
                raise RuntimeError("child reaped unexpectedly")
            if reaped_pid == 0:
                continue
            proc.returncode = os.waitstatus_to_exitcode(wait_status)
            assert proc.stdout is not None and proc.stderr is not None
            raw_stdout = proc.stdout.read(2049)
            # Never include stderr in artifacts; accidental contents could leak.
            proc.stderr.read(2049)
            proc.stdout.close()
            proc.stderr.close()
            elapsed = time.monotonic() - job["started"]
            item = {
                "worker": job["index"],
                "exit_code": proc.returncode,
                "timed_out": timed_out,
                "wall_seconds": round(elapsed, 6),
                "cpu_seconds": round(usage.ru_utime + usage.ru_stime, 6),
                "peak_rss_kib": usage.ru_maxrss,
            }
            if proc.returncode == 0 and not timed_out:
                try:
                    fields = parse_child_output(raw_stdout)
                    if int(fields["input_bytes"]) != size_mib * MIB:
                        raise ValueError("reported input length mismatch")
                    item.update({
                        "status": fields["status"],
                        "reason": fields["reason"],
                        "output_bytes": int(fields["output_bytes"]),
                        "changed_parts": int(fields["changed"]),
                        "lua_heap_kib_end": float(fields["lua_heap_kib"]),
                    })
                except (UnicodeError, ValueError):
                    item["status"] = "invalid_metrics"
            else:
                item["status"] = "timeout" if timed_out else "runtime_failure"
            outcomes.append(item)
            del jobs[pid]
        if jobs:
            time.sleep(0.02)

    batch_seconds = time.monotonic() - started
    return {
        "case": case,
        "size_mib": size_mib,
        "concurrency": workers,
        "batch_wall_seconds": round(batch_seconds, 6),
        "sampled_aggregate_rss_peak_kib": sampled_aggregate_rss_peak_kib,
        "outcomes": sorted(outcomes, key=lambda x: x["worker"]),
    }


def summarize(batches: list[dict]) -> list[dict]:
    groups = {}
    for batch in batches:
        key = (batch["case"], batch["size_mib"], batch["concurrency"])
        groups.setdefault(key, []).append(batch)
    summary = []
    for (case, size, concurrency), group in groups.items():
        outcomes = [out for batch in group for out in batch["outcomes"]]
        times = [float(out["wall_seconds"]) for out in outcomes if
                 out["status"] == "success"]
        total_output = sum(out.get("output_bytes", 0) for out in outcomes
                           if out["status"] == "success")
        batch_time = sum(batch["batch_wall_seconds"] for batch in group)
        summary.append({
            "case": case, "size_mib": size, "concurrency": concurrency,
            "success": sum(out["status"] == "success" for out in outcomes),
            "rejected": sum(out["status"] == "rejected" for out in outcomes),
            "failed": sum(out["status"] not in ("success", "rejected") for out in outcomes),
            "median_success_seconds": statistics.median(times) if times else None,
            "p95_success_seconds": percentile(times, 0.95),
            "peak_individual_rss_kib": max((out["peak_rss_kib"] for out in outcomes),
                                          default=0),
            "peak_sampled_aggregate_rss_kib": max(
                (batch["sampled_aggregate_rss_peak_kib"] for batch in group),
                default=0),
            "successful_output_mib_per_second": round(total_output / MIB / batch_time, 3)
                if batch_time else None,
        })
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full-matrix", action="store_true",
                        help="sizes 1..100 MiB, 1/2/5/10 workers; resource guard remains active")
    parser.add_argument("--sizes-mib", default="1")
    parser.add_argument("--concurrency", default="1")
    parser.add_argument("--cases", default=",".join(MIME_MODES))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--memory-budget-mib", type=int, default=512,
                        help="conservative 8x input estimate; skip unsafe combinations")
    parser.add_argument("--address-space-mib", type=int, default=1536,
                        help="per-Lua-process RLIMIT_AS")
    parser.add_argument("--timeout-seconds", type=float, default=120.0)
    parser.add_argument("--lua", default="lua5.1")
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--source-sha", default="unknown",
                        help="label baseline's exact source SHA (no mutation of git)")
    args = parser.parse_args(argv)
    try:
        sizes = list(FULL_SIZES) if args.full_matrix else integers(
            args.sizes_mib, minimum=1, maximum=101)
        concurrencies = list(FULL_CONCURRENCY) if args.full_matrix else integers(
            args.concurrency, minimum=1, maximum=10)
        cases = args.cases.split(",")
        if not cases or len(set(cases)) != len(cases) or any(c not in MODES for c in cases):
            raise ValueError("cases must be unique members of " + ",".join(MODES))
        if args.repeats not in range(1, 21):
            raise ValueError("repeats must be between 1 and 20")
        if not 64 <= args.memory_budget_mib <= 131072:
            raise ValueError("memory budget must be between 64 and 131072 MiB")
        if not 128 <= args.address_space_mib <= 131072:
            raise ValueError("address space limit must be between 128 and 131072 MiB")
        if not 1 <= args.timeout_seconds <= 3600:
            raise ValueError("timeout must be between 1 and 3600 seconds")
    except ValueError as exc:
        parser.error(str(exc))
    if sys.platform != "linux" or not shutil.which(args.lua):
        parser.error("Linux and the requested Lua interpreter (default lua5.1) are required")

    version = subprocess.run([args.lua, "-v"], capture_output=True, check=True,
                             text=True).stderr.strip()
    if not version:
        version = subprocess.run([args.lua, "-v"], capture_output=True, check=True,
                                 text=True).stdout.strip()
    report = {
        "schema": 1,
        "measurement_class": "standalone_lua_mocks_not_native_rspamd",
        "source_sha": args.source_sha,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "lua": version,
            "cpu_count": os.cpu_count(),
            "address_space_mib_per_child": args.address_space_mib,
            "memory_budget_mib": args.memory_budget_mib,
            "peak_rss_unit": "KiB (Linux ru_maxrss)",
        },
        "caveats": [
            "Lua task and MIME parts are mocks, not Rspamd 4.2.3 userdata",
            "mime_view mocks reproduce 4.2.3 find() relative offsets and enforce bounded tostring; this is not native userdata",
            "No real task:set_message, native MIME parse, Postfix, DKIM, SMTP or Milter",
            "RSS includes fixture allocations; no isolated adapter-only peak",
            "Sampled aggregate RSS can miss peaks; individual ru_maxrss is per process",
            "Legacy modes retain their 50 MiB ceiling; phase06 modes explicitly opt in to 100/120 MiB",
            "Virtual 50/75/95/100-MiB cases test byte lengths and object identity but do NOT allocate or hash their claimed payload bytes",
            "Memory budget skips are NOT passes; native Rspamd 4.2.3 and production concurrency are unmeasured",
            "Encoded attachment is synthetic repeated base64, not representative CPU entropy",
        ],
        "skipped": [],
        "batches": [],
    }
    for case in cases:
        for size in sizes:
            for concurrency in concurrencies:
                # A virtual task carries only integer byte lengths and a
                # handful of opaque views; never treat its nominal 100 MiB
                # as resident memory. Physical modes retain conservative 8x
                # peak-RSS estimates and skip unsafe runner combinations.
                predicted_mib = (32 if case in PHASE06_VIRTUAL_MODES
                                 else size * 8) * concurrency
                if predicted_mib > args.memory_budget_mib:
                    report["skipped"].append({
                        "case": case, "size_mib": size, "concurrency": concurrency,
                        "reason": "estimated_peak_exceeds_budget",
                        "estimated_peak_mib": predicted_mib,
                    })
                    continue
                for _ in range(args.repeats):
                    report["batches"].append(run_batch(
                        args.lua, case, size, concurrency, args.timeout_seconds,
                        args.address_space_mib))
    report["summary"] = summarize(report["batches"])
    report["coverage"] = {
        "requested_cells": len(cases) * len(sizes) * len(concurrencies),
        "executed_cells": len(report["summary"]),
        "skipped_cells": len(report["skipped"]),
        "virtual_cells": sum(row["case"] in PHASE06_VIRTUAL_MODES
                             for row in report["summary"]),
        "physical_cells": sum(row["case"] not in PHASE06_VIRTUAL_MODES
                              for row in report["summary"]),
    }
    assert (report["coverage"]["executed_cells"]
            + report["coverage"]["skipped_cells"]
            == report["coverage"]["requested_cells"])
    result = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        # Never write benchmark artifacts inside the repository by default.
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(result, encoding="utf-8")
    else:
        sys.stdout.write(result)
    unexpected = any(
        out["status"] not in ("success", "rejected")
        for batch in report["batches"] for out in batch["outcomes"]
    )
    return 1 if unexpected else 0


if __name__ == "__main__":
    raise SystemExit(main())
