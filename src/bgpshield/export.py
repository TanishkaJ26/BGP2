"""
src/bgpshield/export.py
Exports analytical outputs (RQ1-RQ4, longitudinal series, and curated incidents)
into static JSON files under `web/public/data/` for the Next.js site.
"""

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from bgpshield.analysis.adoption import analyze_adoption
from bgpshield.analysis.correctness import analyze_correctness
from bgpshield.analysis.longitudinal import analyze_longitudinal
from bgpshield.analysis.regional import analyze_regional
from bgpshield.counterfactual import run_counterfactual
from bgpshield.detect.leaks import load_caida_relationships
from bgpshield.incidents import load_incidents_config, replay_all_incidents
from bgpshield.ingest.meta import get_previous_month
from bgpshield.ingest.rpki import load_aspa_dict

logger = logging.getLogger(__name__)


def _write_json(target: Path, payload: Any) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def export_dashboard_data(
    date_str: str,
    collector: str,
    data_dir: Path,
    out_dir: Path = Path("web/public/data"),
    country: str = "IN",
    longitudinal_dates: Optional[List[str]] = None,
) -> Dict[str, str]:
    """
    Runs analytics over stored Parquet tables and writes static JSON files.
    Skips individual exports cleanly if their upstream Parquet tables are missing,
    reporting exact status for each target file.
    """
    data_dir = Path(data_dir)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    status_report: Dict[str, str] = {}

    # 1. RQ1: Adoption & Composability Waterfall
    adoption_file = out_dir / "aspa_adoption.json"
    try:
        analyze_adoption(date_str, collector, data_dir, export_json_path=adoption_file)
        status_report[str(adoption_file)] = "written"
    except FileNotFoundError as exc:
        logger.warning("Skipping %s: %s", adoption_file.name, exc)
        status_report[str(adoption_file)] = f"skipped ({exc})"

    # 2. RQ2: Data Hygiene & False Invalids
    correctness_file = out_dir / "correctness.json"
    try:
        analyze_correctness(date_str, collector, data_dir, export_json_path=correctness_file)
        status_report[str(correctness_file)] = "written"
    except FileNotFoundError as exc:
        logger.warning("Skipping %s: %s", correctness_file.name, exc)
        status_report[str(correctness_file)] = f"skipped ({exc})"

    # 3. RQ4: Regional & Topological Inversion
    regional_file = out_dir / "regional.json"
    try:
        analyze_regional(date_str, data_dir, country=country, export_json_path=regional_file)
        status_report[str(regional_file)] = "written"
    except FileNotFoundError as exc:
        logger.warning("Skipping %s: %s", regional_file.name, exc)
        status_report[str(regional_file)] = f"skipped ({exc})"

    # 4. RQ3: Counterfactual Core Simulation
    counterfactual_file = out_dir / "counterfactual.json"
    try:
        run_counterfactual(date_str, collector, data_dir, export_json_path=counterfactual_file)
        status_report[str(counterfactual_file)] = "written"
    except FileNotFoundError as exc:
        logger.warning("Skipping %s: %s", counterfactual_file.name, exc)
        status_report[str(counterfactual_file)] = f"skipped ({exc})"

    # 5. Historical Incidents Replay
    incidents_file = out_dir / "incidents.json"
    prev_month = get_previous_month(date_str[:7])
    rel_path = data_dir / "as_rel" / f"month={prev_month}" / "relationships.parquet"
    aspas_path = data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"

    if rel_path.exists():
        rel_map = load_caida_relationships(rel_path)
        aspa_dict = load_aspa_dict(aspas_path) if aspas_path.exists() else None
        incidents = load_incidents_config()
        replay_all_incidents(incidents, rel_map, aspa_dict, export_json_path=incidents_file)
        status_report[str(incidents_file)] = "written"
    else:
        status_report[str(incidents_file)] = f"skipped (missing topology for {prev_month})"

    # 6. Longitudinal Time-Series (auto-discover all validated dates if not specified)
    longitudinal_file = out_dir / "longitudinal.json"
    if longitudinal_dates:
        dates_to_scan = longitudinal_dates
    else:
        aspa_root = data_dir / "aspa_results"
        discovered = (
            sorted(p.name.split("=", 1)[1] for p in aspa_root.glob("date=*") if p.is_dir())
            if aspa_root.exists()
            else []
        )
        dates_to_scan = discovered if discovered else [date_str]
    series = analyze_longitudinal(dates_to_scan, collector, data_dir, export_json_path=longitudinal_file)
    if series:
        status_report[str(longitudinal_file)] = "written"
    else:
        status_report[str(longitudinal_file)] = "skipped (no validated snapshots found)"

    # 7. Site Metadata Manifest (records single-collector scope caveat)
    manifest_file = out_dir / "manifest.json"
    _write_json(
        manifest_file,
        {
            "snapshot_date": date_str,
            "collector": collector,
            "anti_circular_topology_month": prev_month,
            "scope_caveat": (
                f"Measurements exported from single collector ({collector}) on {date_str}. "
                "Multi-collector aggregates in the manuscript are not directly comparable."
            ),
            "files": status_report,
        },
    )
    status_report[str(manifest_file)] = "written"

    for path_str, state in status_report.items():
        print(f"  {path_str:<42} : {state}")

    return status_report