"""
tests/test_report.py
Unit tests verifying generation of all seven publication figures from live JSON/Parquet inputs.
"""

import json
from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.detect.leaks import LinkRel
from bgpshield.ingest.bgp import ROUTE_SCHEMA
from bgpshield.ingest.meta import META_SCHEMA, REL_SCHEMA
from bgpshield.ingest.rpki import ASPA_SCHEMA
from bgpshield.report import generate_all_reports
from bgpshield.validate.run import ASPA_RESULT_SCHEMA


def test_generate_all_reports(tmp_path: Path):
    date_str = "2026-09-01"
    prev_month = "2026-08"
    collector = "rrc06"

    json_dir = tmp_path / "json"
    figures_dir = tmp_path / "figures"
    data_dir = tmp_path / "data"
    json_dir.mkdir(parents=True)

    # Minimal JSON exports matching export.py schemas
    (json_dir / "aspa_adoption.json").write_text(json.dumps({
        "date": date_str,
        "collector": collector,
        "total_aspa_publishers": 2,
        "network_adoption_pct": 5.0,
        "waterfall": {
            "route_presence_pct": 40.0,
            "adjacent_validation_pct": 10.0,
            "end_to_end_valid_pct": 1.0,
        },
    }), encoding="utf-8")

    (json_dir / "correctness.json").write_text(json.dumps({
        "record_completeness": {"publisher_omission_pct": 25.0},
        "false_invalids": {"false_invalid_pct": 15.0},
    }), encoding="utf-8")

    (json_dir / "regional.json").write_text(json.dumps({
        "date": date_str,
        "anti_circular_metadata_month": prev_month,
        "country": "IN",
        "top_transit_evaluated": 2,
        "top_transit_adopters": 0,
    }), encoding="utf-8")

    (json_dir / "counterfactual.json").write_text(json.dumps({
        "date": date_str,
        "collector": collector,
        "scenarios": {
            "S0": {"valid_pct": 1.0, "invalid_paths": 100},
            "S1": {"valid_pct": 50.0, "invalid_paths": 300},
            "S2": {"valid_pct": 80.0, "invalid_paths": 400},
            "S3": {"valid_pct": 99.0, "invalid_paths": 500},
        },
    }), encoding="utf-8")

    # Minimal Parquet tables read by fig3, fig4, fig5
    meta_dir = data_dir / "as_meta" / f"month={prev_month}"
    aspas_dir = data_dir / "aspas" / f"date={date_str}"
    routes_dir = data_dir / "routes" / f"date={date_str}" / f"collector={collector}"
    for d in (meta_dir, aspas_dir, routes_dir):
        d.mkdir(parents=True)

    pq.write_table(
        pa.Table.from_pylist([
            {"asn": 100, "country": "IN", "customer_cone_size": 10, "rank": 100},
            {"asn": 200, "country": "IN", "customer_cone_size": 50, "rank": 20},
            {"asn": 300, "country": "US", "customer_cone_size": 500, "rank": 1},
        ], schema=META_SCHEMA),
        meta_dir / "metadata.parquet",
    )
    pq.write_table(
        pa.Table.from_pylist([
            {"date": date_str, "customer_as": 100, "provider_asns": [200], "ta": "apnic"},
        ], schema=ASPA_SCHEMA),
        aspas_dir / "aspas.parquet",
    )
    pq.write_table(
        pa.Table.from_pylist([
            {
                "date": date_str,
                "collector": collector,
                "prefix": "203.0.113.0/24",
                "peer_asn": 300,
                "as_path": [100, 200, 300],
                "origin_asn": 100,
                "path_length": 3,
                "is_invalid_as_set": False,
            },
        ], schema=ROUTE_SCHEMA),
        routes_dir / "routes.parquet",
    )

    generated = generate_all_reports(json_dir=json_dir, figures_dir=figures_dir, data_dir=data_dir)
    assert len(generated) == 7
    for fig_path in generated:
        assert fig_path.exists()
        assert fig_path.stat().st_size > 1000


def test_generate_all_reports_auto_refreshes_latest_date(tmp_path: Path):
    old_date = "2026-08-01"
    latest_date = "2026-09-01"
    prev_month = "2026-08"
    collector = "rrc06"

    json_dir = tmp_path / "json"
    figures_dir = tmp_path / "figures"
    data_dir = tmp_path / "data"
    json_dir.mkdir(parents=True)

    # Stale JSON from an older snapshot
    (json_dir / "aspa_adoption.json").write_text(json.dumps({
        "date": old_date,
        "collector": collector,
        "total_aspa_publishers": 0,
        "network_adoption_pct": 0.0,
        "waterfall": {
            "route_presence_pct": 0.0,
            "adjacent_validation_pct": 0.0,
            "end_to_end_valid_pct": 0.0,
        },
    }), encoding="utf-8")

    # Minimal live Parquet dataset for latest_date
    rel_dir = data_dir / "as_rel" / f"month={prev_month}"
    meta_dir = data_dir / "as_meta" / f"month={prev_month}"
    aspas_dir = data_dir / "aspas" / f"date={latest_date}"
    routes_dir = data_dir / "routes" / f"date={latest_date}" / f"collector={collector}"
    aspa_res_dir = data_dir / "aspa_results" / f"date={latest_date}" / f"collector={collector}"
    for d in (rel_dir, meta_dir, aspas_dir, routes_dir, aspa_res_dir):
        d.mkdir(parents=True)

    pq.write_table(
        pa.Table.from_pylist([
            {"month": prev_month, "as1": 200, "as2": 100, "rel_type": -1},
            {"month": prev_month, "as1": 300, "as2": 200, "rel_type": -1},
        ], schema=REL_SCHEMA),
        rel_dir / "relationships.parquet",
    )
    pq.write_table(
        pa.Table.from_pylist([
            {"asn": 100, "country": "IN", "customer_cone_size": 1, "rank": 3},
            {"asn": 200, "country": "IN", "customer_cone_size": 2, "rank": 2},
            {"asn": 300, "country": "US", "customer_cone_size": 3, "rank": 1},
        ], schema=META_SCHEMA),
        meta_dir / "metadata.parquet",
    )
    pq.write_table(
        pa.Table.from_pylist([
            {"date": latest_date, "customer_as": 100, "provider_asns": [200], "ta": "apnic"},
        ], schema=ASPA_SCHEMA),
        aspas_dir / "aspas.parquet",
    )
    pq.write_table(
        pa.Table.from_pylist([
            {
                "date": latest_date,
                "collector": collector,
                "prefix": "203.0.113.0/24",
                "peer_asn": 300,
                "as_path": [100, 200, 300],
                "origin_asn": 100,
                "path_length": 3,
                "is_invalid_as_set": False,
            },
        ], schema=ROUTE_SCHEMA),
        routes_dir / "routes.parquet",
    )
    pq.write_table(
        pa.Table.from_pylist([
            {
                "date": latest_date,
                "collector": collector,
                "prefix": "203.0.113.0/24",
                "peer_asn": 300,
                "origin_asn": 100,
                "path_length": 3,
                "aspa_state": "Unknown",
                "has_publisher_on_path": True,
                "has_adjacent_publishers": False,
            },
        ], schema=ASPA_RESULT_SCHEMA),
        aspa_res_dir / "aspa_results.parquet",
    )

    generated = generate_all_reports(json_dir=json_dir, figures_dir=figures_dir, data_dir=data_dir)
    assert len(generated) == 7

    refreshed = json.loads((json_dir / "aspa_adoption.json").read_text(encoding="utf-8"))
    assert refreshed["date"] == latest_date