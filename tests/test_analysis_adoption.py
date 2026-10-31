"""
tests/test_analysis_adoption.py
Unit tests verifying Composability Waterfall metrics computation and JSON export.
"""

from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.analysis.adoption import compute_waterfall_metrics
from bgpshield.ingest.rpki import ASPA_SCHEMA
from bgpshield.validate.run import ASPA_RESULT_SCHEMA


def test_compute_waterfall_metrics(tmp_path: Path):
    date_str = "2026-09-01"
    collector = "rrc06"

    aspa_records_path = tmp_path / "aspas.parquet"
    aspa_results_path = tmp_path / "aspa_results.parquet"

    # 1. Mock ASPA records (1 publisher)
    aspas_data = [
        {"date": date_str, "customer_as": 100, "provider_asns": [9498], "ta": "apnic"}
    ]
    pq.write_table(pa.Table.from_pylist(aspas_data, schema=ASPA_SCHEMA), aspa_records_path)

    # 2. Mock ASPA validation results:
    # Route 1: Valid, has_pub=True, has_adj=True
    # Route 2: Unknown, has_pub=True, has_adj=False
    # Route 3: Unknown, has_pub=False, has_adj=False
    # Route 4: Invalid, has_pub=False, has_adj=False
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
            "has_publisher_on_path": True,
            "has_adjacent_publishers": False,
        },
        {
            "date": date_str,
            "collector": collector,
            "prefix": "192.0.2.0/24",
            "peer_asn": 7018,
            "origin_asn": 300,
            "path_length": 3,
            "aspa_state": "Unknown",
            "has_publisher_on_path": False,
            "has_adjacent_publishers": False,
        },
        {
            "date": date_str,
            "collector": collector,
            "prefix": "192.0.2.128/25",
            "peer_asn": 7018,
            "origin_asn": 400,
            "path_length": 3,
            "aspa_state": "Invalid",
            "has_publisher_on_path": False,
            "has_adjacent_publishers": False,
        },
    ]
    pq.write_table(pa.Table.from_pylist(results_data, schema=ASPA_RESULT_SCHEMA), aspa_results_path)

    metrics = compute_waterfall_metrics(aspa_results_path, aspa_records_path)

    assert metrics["total_routes"] == 4
    assert metrics["total_aspa_publishers"] == 1
    # 2 out of 4 routes touch a publisher -> 50.0%
    assert metrics["waterfall"]["route_presence_pct"] == 50.0
    # 1 out of 4 routes has adjacent publishers -> 25.0%
    assert metrics["waterfall"]["adjacent_validation_pct"] == 25.0
    # 1 out of 4 routes is fully Valid -> 25.0%
    assert metrics["waterfall"]["end_to_end_valid_pct"] == 25.0

    assert metrics["verdicts"]["valid"] == 1
    assert metrics["verdicts"]["invalid"] == 1
    assert metrics["verdicts"]["unknown"] == 2