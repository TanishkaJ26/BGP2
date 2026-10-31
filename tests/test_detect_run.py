"""
tests/test_detect_run.py
Unit tests verifying batch leak detection runner and M-1 relationship integration.
"""

from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.detect.run import LEAK_SCHEMA, run_detection
from bgpshield.ingest.bgp import ROUTE_SCHEMA
from bgpshield.ingest.meta import REL_SCHEMA


def test_run_detection_end_to_end(tmp_path: Path):
    date_str = "2026-09-01"
    collector = "rrc06"
    prev_month = "2026-08"

    routes_dir = tmp_path / "routes" / f"date={date_str}" / f"collector={collector}"
    rel_dir = tmp_path / "as_rel" / f"month={prev_month}"
    routes_dir.mkdir(parents=True)
    rel_dir.mkdir(parents=True)

    # 1. Dummy CAIDA relations for month 2026-08:
    # 3356 is provider of 100 (-1)
    # 9498 is provider of 100 (-1)
    rel_records = [
        {"month": prev_month, "as1": 3356, "as2": 100, "rel_type": -1},
        {"month": prev_month, "as1": 9498, "as2": 100, "rel_type": -1},
    ]
    pq.write_table(pa.Table.from_pylist(rel_records, schema=REL_SCHEMA), rel_dir / "relationships.parquet")

    # 2. Dummy routes:
    # Route 1: 3356 -> 100 -> 9498 (p2c followed by c2p => LEAK at AS100)
    # Route 2: 100 -> 3356 (path length 2 => legitimate/unjudgeable)
    route_records = [
        {
            "date": date_str,
            "collector": collector,
            "prefix": "203.0.113.0/24",
            "peer_asn": 9498,
            "as_path": [3356, 100, 9498],
            "origin_asn": 3356,
            "path_length": 3,
            "is_invalid_as_set": False,
        },
        {
            "date": date_str,
            "collector": collector,
            "prefix": "198.51.100.0/24",
            "peer_asn": 3356,
            "as_path": [100, 3356],
            "origin_asn": 100,
            "path_length": 2,
            "is_invalid_as_set": False,
        },
    ]
    pq.write_table(pa.Table.from_pylist(route_records, schema=ROUTE_SCHEMA), routes_dir / "routes.parquet")

    # 3. Execute detection runner
    out_path = run_detection(date_str, collector, tmp_path)
    assert out_path.exists()

    leak_tbl = pq.read_table(out_path).to_pydict()
    assert leak_tbl["is_leak"][0] is True
    assert leak_tbl["leak_asn"][0] == 100
    assert leak_tbl["leak_reason"][0] == "c2p_after_p2c"

    assert leak_tbl["is_leak"][1] is False