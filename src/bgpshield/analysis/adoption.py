"""
src/bgpshield/analysis/adoption.py
Computes RQ1 (The Composability Waterfall) metrics across partitioned
ASPA and ROV evaluation tables.
"""

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional
import pyarrow.parquet as pq

logger = logging.getLogger(__name__)


def compute_waterfall_metrics(
    aspa_results_path: Path,
    aspa_records_path: Path,
) -> Dict[str, Any]:
    """
    Reads an ASPA results Parquet table and the corresponding ASPA attestations table,
    computing the exact Composability Waterfall metrics.
    """
    if not aspa_results_path.exists():
        raise FileNotFoundError(f"ASPA results missing: {aspa_results_path}")
    if not aspa_records_path.exists():
        raise FileNotFoundError(f"ASPA records missing: {aspa_records_path}")

    # 1. Total unique publishers in RPKI
    aspas_table = pq.read_table(aspa_records_path)
    published_ases = set(aspas_table.column("customer_as").to_pylist())
    total_publishers = len(published_ases)

    # 2. Stream through results table to compute waterfall metrics
    results_file = pq.ParquetFile(aspa_results_path)

    total_routes = 0
    routes_touching_publisher = 0
    routes_adjacent_publishers = 0
    routes_valid = 0
    routes_invalid = 0
    routes_unknown = 0
    unique_routed_asns = set()

    for batch in results_file.iter_batches(
        columns=[
            "origin_asn",
            "peer_asn",
            "aspa_state",
            "has_publisher_on_path",
            "has_adjacent_publishers",
        ]
    ):
        pydict = batch.to_pydict()
        batch_size = len(pydict["aspa_state"])
        total_routes += batch_size

        unique_routed_asns.update(pydict["origin_asn"])
        unique_routed_asns.update(pydict["peer_asn"])

        # Aggregate counts
        for pub, adj, state in zip(
            pydict["has_publisher_on_path"],
            pydict["has_adjacent_publishers"],
            pydict["aspa_state"],
        ):
            if pub:
                routes_touching_publisher += 1
            if adj:
                routes_adjacent_publishers += 1

            if state == "Valid":
                routes_valid += 1
            elif state == "Invalid":
                routes_invalid += 1
            elif state == "Unknown":
                routes_unknown += 1

    total_routed_networks = len(unique_routed_asns - {-1, 0})
    network_adoption_rate = (
        (total_publishers / total_routed_networks * 100.0)
        if total_routed_networks > 0
        else 0.0
    )

    metrics = {
        "total_routes": total_routes,
        "total_routed_networks": total_routed_networks,
        "total_aspa_publishers": total_publishers,
        "network_adoption_pct": round(network_adoption_rate, 2),
        "waterfall": {
            "route_presence_count": routes_touching_publisher,
            "route_presence_pct": round(
                (routes_touching_publisher / total_routes * 100.0)
                if total_routes > 0
                else 0.0,
                2,
            ),
            "adjacent_validation_count": routes_adjacent_publishers,
            "adjacent_validation_pct": round(
                (routes_adjacent_publishers / total_routes * 100.0)
                if total_routes > 0
                else 0.0,
                2,
            ),
            "end_to_end_valid_count": routes_valid,
            "end_to_end_valid_pct": round(
                (routes_valid / total_routes * 100.0) if total_routes > 0 else 0.0,
                2,
            ),
        },
        "verdicts": {
            "valid": routes_valid,
            "invalid": routes_invalid,
            "unknown": routes_unknown,
        },
    }

    return metrics


def analyze_adoption(
    date_str: str,
    collector: str,
    data_dir: Path,
    export_json_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Main driver for RQ1: aggregates results from Parquet and writes JSON output if specified.
    """
    data_dir = Path(data_dir)
    aspa_results_path = (
        data_dir
        / "aspa_results"
        / f"date={date_str}"
        / f"collector={collector}"
        / "aspa_results.parquet"
    )
    aspa_records_path = (
        data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"
    )

    logger.info("Computing adoption metrics for %s on %s...", date_str, collector)
    metrics = compute_waterfall_metrics(aspa_results_path, aspa_records_path)
    metrics["date"] = date_str
    metrics["collector"] = collector

    if export_json_path:
        export_json_path = Path(export_json_path)
        export_json_path.parent.mkdir(parents=True, exist_ok=True)
        with open(export_json_path, "w", encoding="utf-8") as f:
            json.dump(metrics, f, indent=2)
        logger.info("Exported adoption metrics to %s", export_json_path)

    return metrics