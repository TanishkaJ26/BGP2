"""
tests/test_validate_run.py
Unit tests verifying batch validation orchestration and composability flags.
"""

from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.ingest.bgp import ROUTE_SCHEMA
from bgpshield.ingest.rpki import ASPA_SCHEMA, VRP_SCHEMA
from bgpshield.validate.run import check_publisher_characteristics, run_validation


def test_check_publisher_characteristics():
    aspas = {
        100: {9498},
        3356: {7018},
    }
    # Path with no publisher
    assert check_publisher_characteristics([10, 20, 30], aspas) == (False, False)

    # Path with isolated publisher (AS100 only)
    assert check_publisher_characteristics([100, 20, 30], aspas) == (True, False)

    # Path with two adjacent publishers (AS100 and AS3356 adjacent)
    assert check_publisher_characteristics([100, 3356, 30], aspas) == (True, True)


def test_run_validation_end_to_end(tmp_path: Path):
    date_str = "2026-09-01"
    collector = "rrc06"

    # Setup directories
    routes_dir = tmp_path / "routes" / f"date={date_str}" / f"collector={collector}"
    vrps_dir = tmp_path / "vrps" / f"date={date_str}"
    aspas_dir = tmp_path / "aspas" / f"date={date_str}"
    routes_dir.mkdir(parents=True)
    vrps_dir.mkdir(parents=True)
    aspas_dir.mkdir(parents=True)

    # 1. Dummy VRP
    vrp_data = [{"date": date_str, "prefix": "203.0.113.0/24", "max_length": 24, "origin_asn": 100, "ta": "apnic"}]
    pq.write_table(pa.Table.from_pylist(vrp_data, schema=VRP_SCHEMA), vrps_dir / "vrps.parquet")

    # 2. Dummy ASPA
    aspa_data = [{"date": date_str, "customer_as": 100, "provider_asns": [9498], "ta": "apnic"}]
    pq.write_table(pa.Table.from_pylist(aspa_data, schema=ASPA_SCHEMA), aspas_dir / "aspas.parquet")

    # 3. Dummy Routes: one Valid ROV, one Invalid AS_SET
    route_data = [
        {
            "date": date_str,
            "collector": collector,
            "prefix": "203.0.113.0/24",
            "peer_asn": 7018,
            "as_path": [100, 9498, 7018],
            "origin_asn": 100,
            "path_length": 3,
            "is_invalid_as_set": False,
        },
        {
            "date": date_str,
            "collector": collector,
            "prefix": "198.51.100.0/24",
            "peer_asn": 7018,
            "as_path": [],
            "origin_asn": -1,
            "path_length": 0,
            "is_invalid_as_set": True,
        },
    ]
    pq.write_table(pa.Table.from_pylist(route_data, schema=ROUTE_SCHEMA), routes_dir / "routes.parquet")

    # 4. Run validation
    rov_out, aspa_out = run_validation(date_str, collector, tmp_path)

    assert rov_out.exists()
    assert aspa_out.exists()

    rov_tbl = pq.read_table(rov_out).to_pydict()
    assert rov_tbl["rov_state"][0] == "Valid"

    aspa_tbl = pq.read_table(aspa_out).to_pydict()
    assert aspa_tbl["aspa_state"][1] == "Invalid"  # AS_SET flagged Invalid