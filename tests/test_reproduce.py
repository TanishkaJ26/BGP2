"""
tests/test_reproduce.py
Unit tests verifying acceptance fixture parity checking and update flags.
"""

import json
from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.detect.run import LEAK_SCHEMA
from bgpshield.ingest.bgp import ROUTE_SCHEMA
from bgpshield.reproduce import run_reproduce
from bgpshield.validate.run import ASPA_RESULT_SCHEMA, ROV_RESULT_SCHEMA


def test_reproduce_parity_check(tmp_path: Path):
    date_str = "2026-09-01"
    collector = "rrc06"
    data_dir = tmp_path / "data"
    raw_dir = tmp_path / "raw"
    fixture_path = tmp_path / "reproduce_small.json"

    # Create mock Parquet tables
    routes_dir = data_dir / "routes" / f"date={date_str}" / f"collector={collector}"
    rov_dir = data_dir / "rov_results" / f"date={date_str}" / f"collector={collector}"
    aspa_dir = data_dir / "aspa_results" / f"date={date_str}" / f"collector={collector}"
    leaks_dir = data_dir / "leaks" / f"date={date_str}" / f"collector={collector}"
    for d in (routes_dir, rov_dir, aspa_dir, leaks_dir):
        d.mkdir(parents=True)

    pq.write_table(
        pa.Table.from_pylist(
            [{
                "date": date_str,
                "collector": collector,
                "prefix": "203.0.113.0/24",
                "peer_asn": 7018,
                "as_path": [100, 9498, 7018],
                "origin_asn": 100,
                "path_length": 3,
                "is_invalid_as_set": False,
            }],
            schema=ROUTE_SCHEMA,
        ),
        routes_dir / "routes.parquet",
    )

    pq.write_table(
        pa.Table.from_pylist(
            [{
                "date": date_str,
                "collector": collector,
                "prefix": "203.0.113.0/24",
                "origin_asn": 100,
                "rov_state": "Valid",
            }],
            schema=ROV_RESULT_SCHEMA,
        ),
        rov_dir / "rov_results.parquet",
    )

    pq.write_table(
        pa.Table.from_pylist(
            [{
                "date": date_str,
                "collector": collector,
                "prefix": "203.0.113.0/24",
                "peer_asn": 7018,
                "origin_asn": 100,
                "path_length": 3,
                "aspa_state": "Unknown",
                "has_publisher_on_path": True,
                "has_adjacent_publishers": False,
            }],
            schema=ASPA_RESULT_SCHEMA,
        ),
        aspa_dir / "aspa_results.parquet",
    )

    pq.write_table(
        pa.Table.from_pylist([], schema=LEAK_SCHEMA),
        leaks_dir / "leaks.parquet",
    )

    # Write matching fixture
    fixture_data = {
        "date": date_str,
        "collector": collector,
        "budget_seconds": 60,
        "counts": {
            "routes": 1,
            "rov_valid": 1,
            "aspa_invalid": 0,
            "leaks": 0,
        },
    }
    with open(fixture_path, "w", encoding="utf-8") as f:
        json.dump(fixture_data, f)

    passed, report = run_reproduce(
        data_dir=data_dir,
        raw_cache_dir=raw_dir,
        fixture_path=fixture_path,
        skip_pipeline=True,
    )

    assert passed is True
    assert report["numbers"] == "MATCH"
    assert report["time"] == "PASS"