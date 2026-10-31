"""
src/bgpshield/analysis/longitudinal.py
Aggregates multi-snapshot ASPA and ROV metrics across historical weekly dumps
(Oct 2023 to Oct 2026) to demonstrate the longitudinal flatline in path security.
"""

import csv
import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional
import pyarrow.parquet as pq

logger = logging.getLogger(__name__)


def aggregate_snapshot_metrics(
    date_str: str,
    collector: str,
    data_dir: Path,
) -> Optional[Dict[str, Any]]:
    """
    Extracts high-level adoption and validation counts for a single snapshot date.
    Returns None if data for that date has not been ingested/validated.
    """
    data_dir = Path(data_dir)
    aspas_path = data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"
    vrps_path = data_dir / "vrps" / f"date={date_str}" / "vrps.parquet"
    aspa_res_path = (
        data_dir
        / "aspa_results"
        / f"date={date_str}"
        / f"collector={collector}"
        / "aspa_results.parquet"
    )

    if not aspas_path.exists() or not aspa_res_path.exists():
        return None

    # Count ASPA publishers and records
    aspa_tbl = pq.read_table(aspas_path)
    total_aspa_records = len(aspa_tbl)
    unique_publishers = len(set(aspa_tbl.column("customer_as").to_pylist()))

    # Count VRPs if available
    vrp_count = 0
    if vrps_path.exists():
        vrp_tbl = pq.read_table(vrps_path)
        vrp_count = len(vrp_tbl)

    # Count validation states
    res_file = pq.ParquetFile(aspa_res_path)
    total_routes = 0
    routes_valid = 0
    routes_invalid = 0
    routes_unknown = 0
    routes_touching_pub = 0
    routes_adjacent_pub = 0

    for batch in res_file.iter_batches(
        columns=[
            "aspa_state",
            "has_publisher_on_path",
            "has_adjacent_publishers",
        ]
    ):
        pydict = batch.to_pydict()
        total_routes += len(pydict["aspa_state"])
        for state, pub, adj in zip(
            pydict["aspa_state"],
            pydict["has_publisher_on_path"],
            pydict["has_adjacent_publishers"],
        ):
            if state == "Valid":
                routes_valid += 1
            elif state == "Invalid":
                routes_invalid += 1
            elif state == "Unknown":
                routes_unknown += 1

            if pub:
                routes_touching_pub += 1
            if adj:
                routes_adjacent_pub += 1

    return {
        "date": date_str,
        "collector": collector,
        "vrp_count": vrp_count,
        "aspa_records_count": total_aspa_records,
        "aspa_publishers_count": unique_publishers,
        "total_routes": total_routes,
        "route_presence_pct": round(
            (routes_touching_pub / total_routes * 100.0) if total_routes > 0 else 0.0,
            2,
        ),
        "adjacent_validation_pct": round(
            (routes_adjacent_pub / total_routes * 100.0) if total_routes > 0 else 0.0,
            2,
        ),
        "end_to_end_valid_pct": round(
            (routes_valid / total_routes * 100.0) if total_routes > 0 else 0.0,
            2,
        ),
        "routes_valid": routes_valid,
        "routes_invalid": routes_invalid,
        "routes_unknown": routes_unknown,
    }


def analyze_longitudinal(
    snapshot_dates: List[str],
    collector: str,
    data_dir: Path,
    export_csv_path: Optional[Path] = None,
    export_json_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """
    Iterates across a list of weekly snapshot dates, compiling the longitudinal series.
    """
    logger.info("Compiling longitudinal series across %d dates...", len(snapshot_dates))
    series: List[Dict[str, Any]] = []

    for d in sorted(snapshot_dates):
        metrics = aggregate_snapshot_metrics(d, collector, data_dir)
        if metrics:
            series.append(metrics)
        else:
            logger.debug("Snapshot data missing for date %s, skipping", d)

    # Export to CSV if specified
    if export_csv_path and series:
        export_csv_path = Path(export_csv_path)
        export_csv_path.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = list(series[0].keys())
        with open(export_csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(series)
        logger.info("Exported longitudinal CSV to %s", export_csv_path)

    # Export to JSON if specified
    if export_json_path and series:
        export_json_path = Path(export_json_path)
        export_json_path.parent.mkdir(parents=True, exist_ok=True)
        with open(export_json_path, "w", encoding="utf-8") as f:
            json.dump(series, f, indent=2)
        logger.info("Exported longitudinal JSON to %s", export_json_path)

    return series