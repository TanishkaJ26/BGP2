"""
tests/test_ingest_meta.py
Unit tests verifying anti-circular month calculation, CAIDA rel parsing, and RIR stats parsing.
"""

from bgpshield.ingest.meta import (
    compute_customer_cones,
    get_previous_month,
    parse_caida_as_rel,
    parse_rir_delegated_stats,
)


def test_anti_circular_previous_month():
    assert get_previous_month("2026-09") == "2026-08"
    assert get_previous_month("2026-01") == "2025-12"


def test_parse_caida_as_rel():
    sample_caida = """
# CAIDA AS Relationships
# format: <provider-as>|<customer-as>|-1
3356|9498|-1
# format: <peer-as>|<peer-as>|0
1299|3356|0
"""
    records = parse_caida_as_rel(sample_caida, "2026-08")
    assert len(records) == 2
    assert records[0] == {"month": "2026-08", "as1": 3356, "as2": 9498, "rel_type": -1}
    assert records[1] == {"month": "2026-08", "as1": 1299, "as2": 3356, "rel_type": 0}


def test_parse_rir_delegated_stats():
    sample_rir = """
# RIR delegated stats sample
ripencc|NL|asn|100|1|20010101|allocated
ripencc|IN|asn|9498|2|20020202|allocated
ripencc|US|ipv4|192.0.2.0|256|20030303|assigned
"""
    country_map = parse_rir_delegated_stats(sample_rir)
    assert country_map[100] == "NL"
    assert country_map[9498] == "IN"
    assert country_map[9499] == "IN"  # Because count was 2 (9498 and 9499)
    assert 200 not in country_map


def test_compute_customer_cones():
    rels = [
        {"month": "2026-08", "as1": 3356, "as2": 9498, "rel_type": -1},
        {"month": "2026-08", "as1": 9498, "as2": 100, "rel_type": -1},
        {"month": "2026-08", "as1": 1299, "as2": 3356, "rel_type": 0},
    ]
    cones, ranks = compute_customer_cones(rels)
    assert cones[3356] == 3
    assert cones[9498] == 2
    assert cones[100] == 1
    assert cones[1299] == 1
    assert ranks[3356] == 1
    assert ranks[9498] == 2