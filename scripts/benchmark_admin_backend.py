#!/usr/bin/env python3
"""Authenticated, read-only admin API load measurements against localhost CI.

Requires the explicit disposable-db marker and test administrator credentials.
Does not read production credentials, mutate data, or benchmark mail delivery.
"""
import argparse
import asyncio
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import statistics
import time
from urllib.parse import urlsplit

import httpx2 as httpx

# Benchmark-only transport settings: expire idle sockets before Uvicorn's
# default 5-second keep-alive timeout. A transport error still fails the run.
BENCHMARK_HTTP_LIMITS = {
    "max_connections": 48,
    "max_keepalive_connections": 16,
    "keepalive_expiry": 1.0,
}

ENDPOINTS = (
    "/admin/system",
    "/domains/",
    "/api/admin/signatures",
    "/api/admin/signature-groups",
    "/api/admin/rules",
    "/api/admin/identity-providers",
    "/api/admin/system-status",
    "/api/admin/backups/history?page=1&page_size=7",
)


def percentile(values, proportion):
    values = sorted(values)
    if not values:
        return None
    pos = (len(values) - 1) * proportion
    low = int(pos)
    high = min(low + 1, len(values) - 1)
    return round(values[low] + (values[high] - values[low]) * (pos - low), 2)


def validate_origin(origin):
    target = urlsplit(origin)
    if target.scheme != "http" or target.path not in ("", "/") or target.username or target.password or target.query or target.fragment:
        raise ValueError("Benchmark requires a plain localhost HTTP origin")
    try:
        loopback = ipaddress.ip_address(target.hostname or "").is_loopback
    except ValueError:
        loopback = target.hostname == "localhost"
    if not loopback:
        raise ValueError("Benchmark refuses non-loopback hosts")
    return origin.rstrip("/")


def validate_profile_shape(pool_size: int, max_overflow: int, signatures: int, domains: int) -> None:
    if type(pool_size) is not int or not 1 <= pool_size <= 50:
        raise ValueError("Pool size must be 1..50")
    if type(max_overflow) is not int or not 0 <= max_overflow <= 50:
        raise ValueError("Pool overflow must be 0..50")
    from scripts.seed_admin_backend_benchmark import validate_fixture_shape
    validate_fixture_shape(signatures, domains)


async def run(origin, email, password, samples, stages, label):
    async with httpx.AsyncClient(base_url=origin, follow_redirects=False,
                                 timeout=httpx.Timeout(20.0), trust_env=False,
                                 limits=httpx.Limits(**BENCHMARK_HTTP_LIMITS)) as client:
        response = await client.get("/login")
        if response.status_code != 200:
            raise RuntimeError("Disposable local administrator login page failed")
        token = re.search(r'name="csrf_token"\s+value="([^"]+)"', response.text)
        if token is None:
            raise RuntimeError("Login CSRF field not found")
        auth = await client.post("/login", data={
            "email": email, "password": password, "csrf_token": token.group(1),
        })
        if auth.status_code != 303:
            raise RuntimeError(f"Disposable administrator authentication failed: {auth.status_code}")
        report = {"recorded_at": datetime.now(timezone.utc).isoformat(),
                  "workers": label, "runner": platform.platform(),
                  "cpu_count": os.cpu_count(), "samples_per_endpoint": samples,
                  "http_client_limits": BENCHMARK_HTTP_LIMITS.copy(),
                  "results": {}}
        for path in ENDPOINTS:
            warm = await client.get(path)
            if warm.status_code != 200:
                raise RuntimeError(f"Warmup HTTP {warm.status_code} on {path}")
            endpoint_results = {}
            for concurrency in stages:
                semaphore = asyncio.Semaphore(concurrency)
                async def request_one(index):
                    async with semaphore:
                        start = time.perf_counter()
                        try:
                            result = await client.get(path)
                            elapsed = (time.perf_counter() - start) * 1000
                            return elapsed, result.status_code, None, None, index
                        except httpx.HTTPError as error:
                            return ((time.perf_counter() - start) * 1000, 0,
                                    type(error).__name__, str(error)[:160], index)
                start = time.perf_counter()
                results = await asyncio.gather(*(request_one(i) for i in range(samples)))
                total_seconds = max(time.perf_counter() - start, 0.000001)
                latencies = [entry[0] for entry in results]
                codes = Counter(str(entry[1]) for entry in results)
                errors = Counter(entry[2] for entry in results if entry[2])
                failed = sum(1 for entry in results if entry[1] != 200)
                error_samples = [
                    {"request_index": entry[4], "type": entry[2], "detail": entry[3]}
                    for entry in results if entry[2]
                ][:3]
                endpoint_results[str(concurrency)] = {
                    "n": len(results),
                    "p50_ms": percentile(latencies, .50),
                    "p95_ms": percentile(latencies, .95),
                    "p99_ms": percentile(latencies, .99),
                    "mean_ms": round(statistics.mean(latencies), 2),
                    "requests_per_second": round(len(results) / total_seconds, 2),
                    "failures": failed,
                    "status_codes": dict(codes),
                    "network_errors": dict(errors),
                    "transport_error_examples": error_samples,
                }
                if error_samples:
                    print(f"workers={label} path={path} concurrency={concurrency} "
                          f"transport_diagnostics={error_samples!r}", flush=True)
                print(f"workers={label} path={path} concurrency={concurrency} "
                      f"p50={endpoint_results[str(concurrency)]['p50_ms']} "
                      f"p95={endpoint_results[str(concurrency)]['p95_ms']} "
                      f"p99={endpoint_results[str(concurrency)]['p99_ms']} "
                      f"http={dict(codes)} errors={dict(errors)}", flush=True)
            report["results"][path] = endpoint_results
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", default="http://127.0.0.1:8085")
    parser.add_argument("--samples", type=int, default=80)
    parser.add_argument("--workers", type=int, choices=(1, 2), required=True)
    parser.add_argument("--profile", choices=("baseline", "dense"), default="baseline")
    parser.add_argument("--pool-size", type=int, default=5)
    parser.add_argument("--max-overflow", type=int, default=10)
    parser.add_argument("--catalog-signatures", type=int, default=60)
    parser.add_argument("--catalog-domains", type=int, default=1)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    if os.getenv("BENCHMARK_DISPOSABLE_DB") != "1":
        raise RuntimeError("BENCHMARK_DISPOSABLE_DB=1 is required")
    if not 30 <= args.samples <= 1000:
        raise ValueError("Samples must be between 30 and 1000")
    origin = validate_origin(args.origin)
    validate_profile_shape(args.pool_size, args.max_overflow,
                           args.catalog_signatures, args.catalog_domains)
    email = os.getenv("PERF_ADMIN_EMAIL", "")
    password = os.getenv("PERF_ADMIN_PASSWORD", "")
    if not email or not password:
        raise RuntimeError("Disposable administrator credentials are required")
    report = asyncio.run(run(origin, email, password, args.samples, (1, 8, 24), args.workers))
    report["fixture"] = {
        "profile": args.profile,
        "workers": args.workers,
        "pool_size_per_worker": args.pool_size,
        "max_overflow_per_worker": args.max_overflow,
        "max_app_connections": args.workers * (args.pool_size + args.max_overflow),
        "signatures": args.catalog_signatures,
        "domains": args.catalog_domains,
    }
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Recorded {len(report['results'])} endpoints, P50/P95/P99, 1/8/24 concurrency; worker count {args.workers}")
    failures = [
        (path, concurrency, stage["status_codes"], stage["network_errors"])
        for path, stages in report["results"].items()
        for concurrency, stage in stages.items() if stage["failures"]
    ]
    if failures:
        raise RuntimeError(f"Backend load returned unexpected errors: {failures!r}")


if __name__ == "__main__":
    main()
