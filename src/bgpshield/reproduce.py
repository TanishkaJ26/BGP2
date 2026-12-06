"""
src/bgpshield/reproduce.py
Single-command acceptance test harness (`bgpshield reproduce`).
Runs ingestion, validation, and leak detection for the baseline snapshot
and compares exact counts against committed fixtures.
"""

import json
import logging
import time
from pathlib import Path
from typing import Any, Dict, Tuple
import pyarrow.parquet as pq

from bgpshield.detect.run import run_detection
from bgpshield.ingest.bgp import ingest_bgp
from bgpshield.ingest.meta import get_previous_month, ingest_meta
from bgpshield.ingest.rpki import ingest_rpki
from bgpshield.validate.run import run_validation

logger = logging.getLogger(__name__)

DEFAULT_FIXTURE = {
    "date": "2026-09-01",
    "collector": "rrc06",
    "budget_seconds": 1800,  # 30-minute execution budget
    "counts": {
        "routes": 6751923,
        "rov_valid": 4812513,
        "aspa_invalid": 17865,
    },
}


def extract_run_counts(
    date_str: str, collector: str, data_dir: Path
) -> Dict[str, int]:
    """Reads generated Parquet tables and extracts exact summary counts."""
    data_dir = Path(data_dir)
    routes_path = data_dir / "routes" / f"date={date_str}" / f"collector={collector}" / "routes.parquet"
    rov_path = data_dir / "rov_results" / f"date={date_str}" / f"collector={collector}" / "rov_results.parquet"
    aspa_path = data_dir / "aspa_results" / f"date={date_str}" / f"collector={collector}" / "aspa_results.parquet"
    leaks_path = data_dir / "leaks" / f"date={date_str}" / f"collector={collector}" / "leaks.parquet"

    if not routes_path.exists():
        raise FileNotFoundError(f"Missing routes table: {routes_path}")

    routes_count = pq.read_metadata(routes_path).num_rows

    rov_valid = 0
    if rov_path.exists():
        rov_tbl = pq.read_table(rov_path, columns=["rov_state"])
        rov_valid = sum(1 for state in rov_tbl.column("rov_state").to_pylist() if state == "Valid")

    aspa_invalid = 0
    if aspa_path.exists():
        aspa_tbl = pq.read_table(aspa_path, columns=["aspa_state"])
        aspa_invalid = sum(1 for state in aspa_tbl.column("aspa_state").to_pylist() if state == "Invalid")

    leaks_count = 0
    if leaks_path.exists():
        leaks_tbl = pq.read_table(leaks_path, columns=["is_leak"])
        leaks_count = sum(1 for flag in leaks_tbl.column("is_leak").to_pylist() if flag)

    return {
        "routes": routes_count,
        "rov_valid": rov_valid,
        "aspa_invalid": aspa_invalid,
        "leaks": leaks_count,
    }


def run_reproduce(
    data_dir: Path,
    raw_cache_dir: Path,
    fixture_path: Path = Path("tests/fixtures/reproduce_small.json"),
    skip_pipeline: bool = False,
    update_fixture: bool = False,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Executes the full pipeline on the baseline snapshot and compares against fixture counts.
    """
    start_time = time.perf_counter()
    data_dir = Path(data_dir)
    raw_cache_dir = Path(raw_cache_dir)
    fixture_path = Path(fixture_path)

    # Load fixture or fallback to hardcoded baseline
    if fixture_path.exists():
        with open(fixture_path, "r", encoding="utf-8") as f:
            fixture = json.load(f)
    else:
        fixture = DEFAULT_FIXTURE.copy()

    date_str = fixture.get("date", "2026-09-01")
    collector = fixture.get("collector", "rrc06")
    budget = fixture.get("budget_seconds", 1800)

    if not skip_pipeline:
        logger.info("Running clean-room reproduction pipeline for %s (%s)...", date_str, collector)
        prev_month = get_previous_month(date_str[:7])
        ingest_rpki(date_str, data_dir, raw_cache_dir)
        ingest_meta(date_str[:7], data_dir, raw_cache_dir)
        ingest_bgp(date_str, collector, data_dir, raw_cache_dir)
        run_validation(date_str, collector, data_dir)
        run_detection(date_str, collector, data_dir)

    actual_counts = extract_run_counts(date_str, collector, data_dir)
    elapsed = time.perf_counter() - start_time

    if update_fixture:
        fixture_path.parent.mkdir(parents=True, exist_ok=True)
        new_fixture = {
            "date": date_str,
            "collector": collector,
            "budget_seconds": budget,
            "counts": actual_counts,
        }
        with open(fixture_path, "w", encoding="utf-8") as f:
            json.dump(new_fixture, f, indent=2)
        logger.info("Updated baseline fixture at %s", fixture_path)
        return True, {"status": "UPDATED", "counts": actual_counts, "elapsed": round(elapsed, 2)}

    expected_counts = fixture.get("counts", {})
    all_matched = True
    comparison: Dict[str, Any] = {}

    for key, expected_val in expected_counts.items():
        actual_val = actual_counts.get(key, -1)
        matched = actual_val == expected_val
        if not matched:
            all_matched = False
        comparison[key] = {
            "expected": expected_val,
            "actual": actual_val,
            "status": "ok" if matched else "MISMATCH",
        }

    within_budget = elapsed <= budget

    report = {
        "date": date_str,
        "collector": collector,
        "comparison": comparison,
        "numbers": "MATCH" if all_matched else "MISMATCH",
        "time": "PASS" if within_budget else "FAIL",
        "elapsed_seconds": round(elapsed, 2),
    }

    # Print formatted console summary matching specification
    print("=== REPRODUCE ===")
    print(f"date            : {date_str}, collector {collector}")
    for key, info in comparison.items():
        print(f"  {key:<20} {info['actual']:>10,}  {info['status']}")
    print(f"numbers         : {report['numbers']}")
    print(f"time            : {report['time']} ({report['elapsed_seconds']}s)")

    return (all_matched and within_budget), report