"""
tests/test_detect_leaks.py
Unit tests verifying RFC 7908 valley-free route leak classification.
"""

from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.detect.leaks import (
    LinkRel,
    classify_hop,
    detect_valley_free_leak,
    load_caida_relationships,
)
from bgpshield.ingest.meta import REL_SCHEMA


def test_classify_hop(tmp_path: Path):
    rel_path = tmp_path / "relationships.parquet"
    # AS3356 is provider of AS100 (-1), AS1299 and AS3356 are peers (0)
    records = [
        {"month": "2026-08", "as1": 3356, "as2": 100, "rel_type": -1},
        {"month": "2026-08", "as1": 1299, "as2": 3356, "rel_type": 0},
    ]
    pq.write_table(pa.Table.from_pylist(records, schema=REL_SCHEMA), rel_path)

    rel_map = load_caida_relationships(rel_path)
    assert classify_hop(100, 3356, rel_map) == LinkRel.C2P
    assert classify_hop(3356, 100, rel_map) == LinkRel.P2C
    assert classify_hop(1299, 3356, rel_map) == LinkRel.P2P
    assert classify_hop(100, 9999, rel_map) == LinkRel.UNKNOWN


def test_valley_free_legitimate_path():
    # Legitimate path: Origin -> Provider -> Peer -> Customer
    # 100 -(c2p)-> 3356 -(p2p)-> 1299 -(p2c)-> 200
    rel_map = {
        (100, 3356): LinkRel.C2P,
        (3356, 1299): LinkRel.P2P,
        (1299, 200): LinkRel.P2C,
    }
    is_leak, leak_as, _ = detect_valley_free_leak([100, 3356, 1299, 200], rel_map)
    assert is_leak is False
    assert leak_as is None


def test_rfc7908_route_leak_c2p_after_p2c():
    # Route Leak: Transit provider delivers to customer, customer leaks to another provider
    # 3356 -(p2c)-> 100 -(c2p)-> 9498
    rel_map = {
        (3356, 100): LinkRel.P2C,
        (100, 9498): LinkRel.C2P,
    }
    is_leak, leak_as, reason = detect_valley_free_leak([3356, 100, 9498], rel_map)
    assert is_leak is True
    assert leak_as == 100
    assert reason == "c2p_after_p2c"


def test_rfc7908_route_leak_c2p_after_p2p():
    # Route Leak: Peer-to-peer route forwarded to upstream provider
    # 1299 -(p2p)-> 3356 -(c2p)-> 7018
    rel_map = {
        (1299, 3356): LinkRel.P2P,
        (3356, 7018): LinkRel.C2P,
    }
    is_leak, leak_as, reason = detect_valley_free_leak([1299, 3356, 7018], rel_map)
    assert is_leak is True
    assert leak_as == 3356
    assert reason == "c2p_after_p2p"