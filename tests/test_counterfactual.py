"""
tests/test_counterfactual.py
Unit tests verifying synthetic ASPA construction and counterfactual scenario simulations.
"""

from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.counterfactual import (
    build_synthetic_aspas,
    extract_top_transit_asns,
    simulate_scenario,
)
from bgpshield.detect.leaks import LinkRel
from bgpshield.ingest.bgp import ROUTE_SCHEMA
from bgpshield.ingest.meta import META_SCHEMA


def test_build_synthetic_aspas():
    base_aspas = {100: {9498}}
    # CAIDA inferred links:
    # 9498 -> 3356 (C2P)
    # 3356 -> 1299 (P2P - lateral peer, NOT a provider)
    rel_map = {
        (9498, 3356): LinkRel.C2P,
        (3356, 1299): LinkRel.P2P,
    }

    # Synthetically adopt AS9498
    synthetic = build_synthetic_aspas(base_aspas, rel_map, target_asns={9498})

    assert 100 in synthetic
    assert 9498 in synthetic
    assert 3356 in synthetic[9498]
    assert 1299 not in synthetic[9498]  # Lateral peers must not be added as providers


def test_extract_top_transit_asns(tmp_path: Path):
    meta_path = tmp_path / "metadata.parquet"
    records = [
        {"asn": 100, "country": "IN", "customer_cone_size": 10, "rank": 500},
        {"asn": 3356, "country": "US", "customer_cone_size": 15000, "rank": 1},
        {"asn": 9498, "country": "IN", "customer_cone_size": 2500, "rank": 20},
    ]
    pq.write_table(pa.Table.from_pylist(records, schema=META_SCHEMA), meta_path)

    top_2 = extract_top_transit_asns(meta_path, top_n=2)
    assert top_2 == {3356, 9498}


def test_simulate_scenario(tmp_path: Path):
    routes_path = tmp_path / "routes.parquet"
    # Route: 100 -> 9498 -> 3356
    routes_data = [
        {
            "date": "2026-09-01",
            "collector": "rrc06",
            "prefix": "203.0.113.0/24",
            "peer_asn": 3356,
            "origin_asn": 100,
            "as_path": [100, 9498, 3356],
            "path_length": 3,
            "is_invalid_as_set": False,
        }
    ]
    pq.write_table(pa.Table.from_pylist(routes_data, schema=ROUTE_SCHEMA), routes_path)

    # 1. Without AS9498 having an attestation -> Unknown
    base_aspas = {100: {9498}}
    s0_res = simulate_scenario("S0", routes_path, base_aspas)
    assert s0_res["valid_paths"] == 0
    assert s0_res["unknown_paths"] == 1

    # 2. With AS9498 synthetically enabled -> Valid
    s1_aspas = {100: {9498}, 9498: {3356}}
    s1_res = simulate_scenario("S1", routes_path, s1_aspas)
    assert s1_res["valid_paths"] == 1
    assert s1_res["unknown_paths"] == 0
    assert s1_res["repaired_down_ramps"] == 1