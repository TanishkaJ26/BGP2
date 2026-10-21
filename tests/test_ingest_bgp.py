"""
tests/test_ingest_bgp.py
Unit tests verifying collector URL resolution and MRT entry parsing into origin-first paths.
"""

from unittest.mock import MagicMock
from bgpshield.ingest.bgp import get_collector_url, parse_mrt_entry


def test_get_collector_url():
    url = get_collector_url("rrc06", "2026-09-01")
    assert "rrc06/2026.09/bview.20260901.0000.gz" in url

    rv_url = get_collector_url("route-views2", "2026-09-01")
    assert "bgpdata/2026.09/RIBS/rib.20260901.0000.bz2" in rv_url


def test_parse_mrt_entry_origin_first_reversal():
    # Simulated mrtparse entry: AS_SEQUENCE with wire order [7018, 3356, 100]
    mock_entry = MagicMock()
    mock_entry.data = {
        "prefix": "203.0.113.0",
        "length": 24,
        "rib_entries": [
            {
                "peer_index": 0,
                "path_attributes": [
                    {
                        "type": {"value": 2},  # AS_PATH
                        "value": [
                            {
                                "type": {"value": 2},  # AS_SEQUENCE
                                "value": [7018, 3356, 100],  # receiver-first
                            }
                        ],
                    }
                ],
            }
        ],
    }

    parsed = list(parse_mrt_entry(mock_entry, "2026-09-01", "rrc06"))
    assert len(parsed) == 1
    route = parsed[0]

    assert route["prefix"] == "203.0.113.0/24"
    # Verify path was normalized to ORIGIN-FIRST: [100, 3356, 7018]
    assert route["as_path"] == [100, 3356, 7018]
    assert route["origin_asn"] == 100
    assert route["peer_asn"] == 7018
    assert route["is_invalid_as_set"] is False


def test_parse_mrt_entry_as_set():
    # Simulated entry with an AS_SET segment (type 1)
    mock_entry = MagicMock()
    mock_entry.data = {
        "prefix": "198.51.100.0",
        "length": 24,
        "rib_entries": [
            {
                "peer_index": 0,
                "path_attributes": [
                    {
                        "type": {"value": 2},
                        "value": [
                            {"type": {"value": 1}, "value": [100, 200]},  # AS_SET
                        ],
                    }
                ],
            }
        ],
    }

    parsed = list(parse_mrt_entry(mock_entry, "2026-09-01", "rrc06"))
    assert len(parsed) == 1
    route = parsed[0]
    assert route["is_invalid_as_set"] is True