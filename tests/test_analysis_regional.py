"""
tests/test_analysis_regional.py
Unit tests verifying Spearman's rank correlation and national transit hierarchy analysis.
"""

from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.analysis.regional import analyze_country_transit, compute_spearmans_rho
from bgpshield.ingest.meta import META_SCHEMA


def test_spearmans_rho_perfect_inversion():
    # Large networks have 0 adoption, small networks have 1 adoption
    cones = [10000.0, 5000.0, 100.0, 1.0]
    adoption = [0.0, 0.0, 1.0, 1.0]
    rho = compute_spearmans_rho(cones, adoption)
    assert rho < 0  # Statistically inverted


def test_analyze_country_transit(tmp_path: Path):
    meta_path = tmp_path / "metadata.parquet"

    # Mock metadata:
    # AS9498 (IN): Cone 1500 (Top transit provider)
    # AS100 (IN): Cone 0 (Edge stub network)
    # AS3356 (US): Cone 10000 (US transit)
    records = [
        {"asn": 9498, "country": "IN", "customer_cone_size": 1500, "rank": 20},
        {"asn": 100, "country": "IN", "customer_cone_size": 0, "rank": 50000},
        {"asn": 3356, "country": "US", "customer_cone_size": 10000, "rank": 1},
    ]
    pq.write_table(pa.Table.from_pylist(records, schema=META_SCHEMA), meta_path)

    # ASPA dict: Only the stub AS100 adopted! AS9498 has published nothing.
    aspa_dict = {100: {9498}}

    results = analyze_country_transit("IN", meta_path, aspa_dict, top_n=2)

    assert results["country"] == "IN"
    assert results["total_country_networks"] == 2
    assert results["top_transit_evaluated"] == 2
    assert results["top_transit_adopters"] == 1  # Only 1 out of 2 adopted

    # Top network must be AS9498 with no ASPA record
    top_1 = results["top_transit_networks"][0]
    assert top_1["asn"] == 9498
    assert top_1["has_aspa_record"] is False

    # Second network is AS100 with ASPA record
    top_2 = results["top_transit_networks"][1]
    assert top_2["asn"] == 100
    assert top_2["has_aspa_record"] is True