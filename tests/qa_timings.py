"""Timings from isolated fixtures only. Never log URLs, bodies or account data."""

import json
import math
import statistics
import time


def summarize(seconds):
    values = sorted(seconds)
    if not values:
        raise ValueError("No timing samples")
    return {
        "count": len(values),
        "median_ms": round(statistics.median(values) * 1000, 3),
        "p95_ms": round(values[math.ceil(0.95 * len(values)) - 1] * 1000, 3),
        "max_ms": round(values[-1] * 1000, 3),
    }


def report(label, seconds):
    print("QA_TIMING", label, json.dumps(summarize(seconds)), flush=True)


def measure_scheduler(runtime):
    """Use the two synthetic accounts in test_mailguard_4413's temporary DB."""
    with runtime.db() as db:
        db.execute(
            "INSERT INTO scan_folders(account,folder,history,status) "
            "VALUES(2,'qa-pending',0,'In attesa')"
        )
    try:
        for account, state, expected in ((1, "idle", 30), (2, "pending", 1)):
            samples = []
            for _ in range(50):
                start = time.perf_counter()
                delay = runtime.account_delay(account)
                samples.append(time.perf_counter() - start)
                if delay != expected:
                    raise AssertionError(f"Unexpected {state} scheduler delay: {delay}")
            report("mailguard.account_delay." + state, samples)
    finally:
        with runtime.db() as db:
            db.execute(
                "DELETE FROM scan_folders WHERE account=2 AND folder='qa-pending'"
            )
