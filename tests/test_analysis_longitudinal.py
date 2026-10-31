"""
tests/test_analysis_longitudinal.py
Unit tests verifying multi-snapshot longitudinal aggregation and CSV/JSON output.
"""

from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.analysis.longitudinal import (
    aggregate_snapshot_metrics,
    analyze_longitudinal,
)
from bgpshield.ingest.rpki import ASPA_SCHEMA, VRP_SCHEMA
from bgpshield.validate.run import ASPA_RESULT_SCHEMA


def test_aggregate_snapshot_metrics(tmp_path: Path):
    date_str = "2026-09-01"
    collector = "rrc06"

    aspas_dir = tmp_path / "aspas" / f"date={date_str}"
    vrps_dir = tmp_path / "vrps" / f"date={date_str}"
    res_dir = tmp_path / "aspa_results" / f"date={date_str}" / f"collector={collector}"

    aspas_dir.mkdir(parents=True)
    vrps_dir.mkdir(parents=True)
    res_dir.mkdir(parents=True)

    # Mock ASPA records (2 records, 1 unique publisher AS100)
    aspa_data = [
        {"date": date_str, "customer_as": 100, "provider_asns": [9498], "ta": "apnic"},
        {"date": date_str, "customer_as": 100, "provider_asns": [3356], "ta": "apnic"},
    ]
    pq.write_table(pa.Table.from_pylist(aspa_data, schema=ASPA_SCHEMA), aspas_dir / "aspas.parquet")

    # Mock VRP records
    vrp_data = [
        {"date": date_str, "prefix": "203.0.113.0/24", "max_length": 24, "origin_asn": 100, "ta": "apnic"}
    ]
    pq.write_table(pa.Table.from_pylist(vrp_data, schema=VRP_SCHEMA), vrps_dir / "vrps.parquet")

    # Mock Results
    results_data = [
        {
            "date": date_str,
            "collector": collector,
            "prefix": "203.0.113.0/24",
            "peer_asn": 7018,
            "origin_asn": 100,
            "path_length": 3,
            "aspa_state": "Valid",
            "has_publisher_on_path": True,
            "has_adjacent_publishers": True,
        },
        {
            "date": date_str,
            "collector": collector,
            "prefix": "198.51.100.0/24",
            "peer_asn": 7018,
            "origin_asn": 200,
            "path_length": 3,
            "aspa_state": "Unknown",
            "has_publisher_on_path": False,
            "has_adjacent_publishers": False,
        },
    ]
    pq.write_table(pa.Table.from_pylist(results_data, schema=ASPA_RESULT_SCHEMA), res_dir / "aspa_results.parquet")

    metrics = aggregate_snapshot_metrics(date_str, collector, tmp_path)
    assert metrics is not None
    assert metrics["date"] == date_str
    assert metrics["aspa_records_count"] == 2
    assert metrics["aspa_publishers_count"] == 1
    assert metrics["vrp_count"] == 1
    assert metrics["total_routes"] == 2
    assert metrics["route_presence_pct"] == 50.0
    assert metrics["adjacent_validation_pct"] == 50.0
    assert metrics["end_to_end_valid_pct"] == 50.0


def test_analyze_longitudinal_csv_export(tmp_path: Path):
    date_str = "2026-09-01"
    collector = "rrc06"

    aspas_dir = tmp_path / "aspas" / f"date={date_str}"
    res_dir = tmp_path / "aspa_results" / f"date={date_str}" / f"collector={collector}"
    aspas_dir.mkdir(parents=True)
    res_dir.mkdir(parents=True)

    aspa_data = [{"date": date_str, "customer_as": 100, "provider_asns": [9498], "ta": "apnic"}]
    pq.write_table(pa.Table.from_pylist(aspa_data, schema=ASPA_SCHEMA), aspas_dir / "aspas.parquet")

    results_data = [{
        "date": date_str,
        "collector": collector,
        "prefix": "203.0.113.0/24",
        "peer_asn": 7018,
        "origin_asn": 100,
        "path_length": 3,
        "aspa_state": "Unknown",
        "has_publisher_on_path": False,
        "has_adjacent_publishers": False,
    }]
    pq.write_table(pa.Table.from_pylist(results_data, schema=ASPA_RESULT_SCHEMA), res_dir / "aspa_results.parquet")

    csv_out = tmp_path / "longitudinal.csv"
    series = analyze_longitudinal([date_str], collector, tmp_path, export_csv_path=csv_out)

    assert len(series) == 1
    assert csv_out.exists()