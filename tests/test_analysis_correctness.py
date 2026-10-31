"""
tests/test_analysis_correctness.py
Unit tests verifying record completeness, missing provider detection,
and false-invalid rate computation.
"""

from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.analysis.correctness import compute_false_invalids, evaluate_record_completeness
from bgpshield.detect.leaks import LinkRel
from bgpshield.ingest.bgp import ROUTE_SCHEMA
from bgpshield.validate.run import ASPA_RESULT_SCHEMA


def test_evaluate_record_completeness():
    # Customer 100 declared providers: [3356]
    # Customer 200 declared providers: [1299, 3356]
    aspa_dict = {
        100: {3356},
        200: {1299, 3356},
    }

    # CAIDA inferred topology:
    # 100 -> 3356 (C2P)
    # 100 -> 9498 (C2P) -> AS100 omitted 9498!
    # 200 -> 1299 (C2P)
    rel_map = {
        (100, 3356): LinkRel.C2P,
        (100, 9498): LinkRel.C2P,
        (200, 1299): LinkRel.C2P,
    }

    total_pub, omissions, missing_dict, freq = evaluate_record_completeness(aspa_dict, rel_map)

    assert total_pub == 2
    assert omissions == 1
    assert 100 in missing_dict
    assert missing_dict[100] == [9498]
    assert freq[9498] == 1


def test_compute_false_invalids(tmp_path: Path):
    aspa_res_path = tmp_path / "aspa_results.parquet"
    routes_path = tmp_path / "routes.parquet"

    # Route 1: ASPA-Invalid, but legitimate valley-free path: 100 -(c2p)-> 3356 -(p2c)-> 200
    # -> False Invalid!
    # Route 2: ASPA-Invalid, and is an actual valley leak: 3356 -(p2c)-> 100 -(c2p)-> 9498
    # -> Real Invalid!
    rel_map = {
        (100, 3356): LinkRel.C2P,
        (3356, 200): LinkRel.P2C,
        (3356, 100): LinkRel.P2C,
        (100, 9498): LinkRel.C2P,
    }

    res_data = [
        {
            "date": "2026-09-01",
            "collector": "rrc06",
            "prefix": "203.0.113.0/24",
            "peer_asn": 200,
            "origin_asn": 100,
            "path_length": 3,
            "aspa_state": "Invalid",
            "has_publisher_on_path": True,
            "has_adjacent_publishers": False,
        },
        {
            "date": "2026-09-01",
            "collector": "rrc06",
            "prefix": "198.51.100.0/24",
            "peer_asn": 9498,
            "origin_asn": 3356,
            "path_length": 3,
            "aspa_state": "Invalid",
            "has_publisher_on_path": True,
            "has_adjacent_publishers": False,
        },
    ]
    pq.write_table(pa.Table.from_pylist(res_data, schema=ASPA_RESULT_SCHEMA), aspa_res_path)

    routes_data = [
        {
            "date": "2026-09-01",
            "collector": "rrc06",
            "prefix": "203.0.113.0/24",
            "peer_asn": 200,
            "origin_asn": 100,
            "as_path": [100, 3356, 200],
            "path_length": 3,
            "is_invalid_as_set": False,
        },
        {
            "date": "2026-09-01",
            "collector": "rrc06",
            "prefix": "198.51.100.0/24",
            "peer_asn": 9498,
            "origin_asn": 3356,
            "as_path": [3356, 100, 9498],
            "path_length": 3,
            "is_invalid_as_set": False,
        },
    ]
    pq.write_table(pa.Table.from_pylist(routes_data, schema=ROUTE_SCHEMA), routes_path)

    total_inv, false_inv, false_inv_pct = compute_false_invalids(aspa_res_path, routes_path, rel_map)

    assert total_inv == 2
    assert false_inv == 1
    assert false_inv_pct == 50.0