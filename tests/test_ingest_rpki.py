"""
tests/test_ingest_rpki.py
Unit tests verifying RPKI JSON ingestion, Parquet conversion, and dictionary loading.
"""

from pathlib import Path
import pyarrow.parquet as pq
from bgpshield.ingest.rpki import parse_rpki_payload, save_as_parquet, load_aspa_dict, ASPA_SCHEMA, VRP_SCHEMA


def test_parse_rpki_payload():
    sample_json = {
        "roas": [
            {"prefix": "203.0.113.0/24", "maxLength": 24, "asn": "AS100", "ta": "apnic"},
            {"prefix": "198.51.100.0/24", "maxLength": 24, "asn": 200, "ta": "ripe"},
        ],
        "aspas": [
            {
                "customer": "AS100",
                "providers": ["AS9498", "AS3356"],
                "ta": "apnic",
            },
            {
                "customer": 200,
                "providers": [{"provider": "AS1299"}],
                "ta": "ripe",
            },
        ],
    }

    vrps, aspas = parse_rpki_payload(sample_json, "2026-09-01")

    assert len(vrps) == 2
    assert vrps[0]["origin_asn"] == 100
    assert vrps[0]["prefix"] == "203.0.113.0/24"
    assert vrps[0]["max_length"] == 24

    assert len(aspas) == 2
    assert aspas[0]["customer_as"] == 100
    assert aspas[0]["provider_asns"] == [3356, 9498]
    assert aspas[1]["customer_as"] == 200
    assert aspas[1]["provider_asns"] == [1299]


def test_aspa_dict_roundtrip(tmp_path: Path):
    target_parquet = tmp_path / "aspas.parquet"
    records = [
        {"date": "2026-09-01", "customer_as": 100, "provider_asns": [9498, 3356], "ta": "apnic"},
        {"date": "2026-09-01", "customer_as": 7018, "provider_asns": [3356], "ta": "arin"},
    ]
    save_as_parquet(records, target_parquet, ASPA_SCHEMA)

    # Verify Parquet table is readable and builds the lookup set P(AS)
    aspa_dict = load_aspa_dict(target_parquet)
    assert 100 in aspa_dict
    assert aspa_dict[100] == {9498, 3356}
    assert aspa_dict[7018] == {3356}
    assert 9999 not in aspa_dict