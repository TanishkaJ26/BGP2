"""
tests/test_export.py
Unit tests verifying static JSON export and graceful missing-data reporting.
"""

import json
from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.export import export_dashboard_data
from bgpshield.ingest.rpki import ASPA_SCHEMA
from bgpshield.validate.run import ASPA_RESULT_SCHEMA


def test_export_dashboard_data_partial(tmp_path: Path):
    date_str = "2026-09-01"
    collector = "rrc06"
    data_dir = tmp_path / "data"
    out_dir = tmp_path / "web_data"

    # Provide only ASPA records & ASPA validation results (skip meta/routes)
    aspas_dir = data_dir / "aspas" / f"date={date_str}"
    res_dir = data_dir / "aspa_results" / f"date={date_str}" / f"collector={collector}"
    aspas_dir.mkdir(parents=True)
    res_dir.mkdir(parents=True)

    pq.write_table(
        pa.Table.from_pylist(
            [{"date": date_str, "customer_as": 100, "provider_asns": [9498], "ta": "apnic"}],
            schema=ASPA_SCHEMA,
        ),
        aspas_dir / "aspas.parquet",
    )

    pq.write_table(
        pa.Table.from_pylist(
            [{
                "date": date_str,
                "collector": collector,
                "prefix": "203.0.113.0/24",
                "peer_asn": 7018,
                "origin_asn": 100,
                "path_length": 3,
                "aspa_state": "Unknown",
                "has_publisher_on_path": True,
                "has_adjacent_publishers": False,
            }],
            schema=ASPA_RESULT_SCHEMA,
        ),
        res_dir / "aspa_results.parquet",
    )

    report = export_dashboard_data(date_str, collector, data_dir, out_dir=out_dir)

    adoption_json = out_dir / "aspa_adoption.json"
    manifest_json = out_dir / "manifest.json"
    assert adoption_json.exists()
    assert manifest_json.exists()
    assert report[str(adoption_json)] == "written"
    assert "skipped" in report[str(out_dir / "correctness.json")]

    manifest = json.loads(manifest_json.read_text(encoding="utf-8"))
    assert manifest["collector"] == collector
    assert manifest["anti_circular_topology_month"] == "2026-08"