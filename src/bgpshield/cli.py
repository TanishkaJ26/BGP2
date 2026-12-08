"""
src/bgpshield/cli.py
Unified CLI entry point (`bgpshield`) dispatching all 15 pipeline subcommands:
version, ingest-rpki, ingest-bgp, ingest-meta, validate, detect, adoption,
correctness, counterfactual, incidents, regional, longitudinal, report, export, reproduce.
"""

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional
import yaml

from bgpshield.analysis.adoption import analyze_adoption
from bgpshield.analysis.correctness import analyze_correctness
from bgpshield.analysis.longitudinal import analyze_longitudinal
from bgpshield.analysis.regional import analyze_regional
from bgpshield.counterfactual import run_counterfactual
from bgpshield.detect.leaks import load_caida_relationships
from bgpshield.detect.run import run_detection
from bgpshield.export import export_dashboard_data
from bgpshield.incidents import load_incidents_config, replay_all_incidents
from bgpshield.ingest.bgp import ingest_bgp
from bgpshield.ingest.meta import get_previous_month, ingest_meta
from bgpshield.ingest.rpki import ingest_rpki
from bgpshield.report import generate_all_reports
from bgpshield.reproduce import run_reproduce
from bgpshield.validate.run import run_validation

__version__ = "0.1.0"
logger = logging.getLogger("bgpshield")

DEFAULT_COLLECTORS = [
    "rrc00",
    "rrc06",
    "rrc23",
    "route-views2",
    "route-views.sg",
    "route-views.sydney",
]


def find_config_path(explicit_path: Optional[str] = None) -> Optional[Path]:
    """Searches upwards from cwd for config/default.yaml, checking BGPSHIELD_CONFIG first."""
    if explicit_path:
        p = Path(explicit_path)
        if not p.exists():
            raise FileNotFoundError(f"Config file not found: {p}")
        return p

    env_cfg = os.environ.get("BGPSHIELD_CONFIG")
    if env_cfg:
        p = Path(env_cfg)
        if p.exists():
            return p

    curr = Path.cwd().resolve()
    for parent in [curr, *curr.parents]:
        candidate = parent / "config" / "default.yaml"
        if candidate.exists():
            return candidate

    pkg_root = Path(__file__).resolve().parents[2]
    fallback = pkg_root / "config" / "default.yaml"
    return fallback if fallback.exists() else None


def load_config(config_path: Optional[Path]) -> dict:
    if config_path and config_path.exists():
        with open(config_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    return {}


def expand_date_range(start_str: str, end_str: str, step_days: int = 7) -> List[str]:
    start = datetime.strptime(start_str, "%Y-%m-%d").date()
    end = datetime.strptime(end_str, "%Y-%m-%d").date()
    dates = []
    curr = start
    while curr <= end:
        dates.append(curr.strftime("%Y-%m-%d"))
        curr += timedelta(days=step_days)
    return dates


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bgpshield",
        description="BGPShield: Reproducible passive-measurement pipeline for RPKI ROV and ASPA.",
    )
    parser.add_argument("--config", type=str, default=None, help="Path to YAML configuration file")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging on stderr")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. version
    subparsers.add_parser("version", help="Print the package version")

    # 2. ingest-rpki
    p_rpki = subparsers.add_parser("ingest-rpki", help="Download RPKI validator output into vrps & aspas")
    p_rpki.add_argument("--date", type=str, default="2026-09-01", help="Snapshot date (YYYY-MM-DD)")
    p_rpki.add_argument("--from", dest="date_from", type=str, default=None, help="Backfill start date")
    p_rpki.add_argument("--to", dest="date_to", type=str, default=None, help="Backfill end date")
    p_rpki.add_argument("--every", type=str, default="7d", help="Backfill cadence (e.g., 7d)")
    p_rpki.add_argument("--force", action="store_true", help="Overwrite existing tables")

    # 3. ingest-bgp
    p_bgp = subparsers.add_parser("ingest-bgp", help="Ingest MRT routing-table dumps into routes")
    p_bgp.add_argument("--date", type=str, default="2026-09-01", help="Snapshot date (YYYY-MM-DD)")
    p_bgp.add_argument("--collectors", type=str, default=None, help="Comma-separated collectors")
    p_bgp.add_argument("--limit", type=int, default=None, help="Max routes per collector (smoke runs)")
    p_bgp.add_argument("--force", action="store_true", help="Overwrite existing tables")

    # 4. ingest-meta
    p_meta = subparsers.add_parser("ingest-meta", help="Build as_rel and as_meta tables for one month")
    p_meta.add_argument("--month", type=str, default="2026-08", help="Target month (YYYY-MM)")
    p_meta.add_argument("--skip-asrank", action="store_true", help="Skip slow AS Rank API walk")
    p_meta.add_argument("--force", action="store_true", help="Overwrite existing tables")

    # 5. validate
    p_val = subparsers.add_parser("validate", help="Run ROV and ASPA validation over stored routes")
    p_val.add_argument("--date", type=str, default="2026-09-01", help="Snapshot date (YYYY-MM-DD)")
    p_val.add_argument("--collectors", type=str, default=None, help="Comma-separated collectors")
    p_val.add_argument("--limit", type=int, default=None, help="Max routes to evaluate")
    p_val.add_argument("--force", action="store_true", help="Overwrite existing results")

    # 6. detect
    p_det = subparsers.add_parser("detect", help="Detect RFC 7908 route leaks in stored routes")
    p_det.add_argument("--date", type=str, default="2026-09-01", help="Snapshot date (YYYY-MM-DD)")
    p_det.add_argument("--collectors", type=str, default=None, help="Comma-separated collectors")
    p_det.add_argument("--limit", type=int, default=None, help="Max routes to evaluate")
    p_det.add_argument("--force", action="store_true", help="Overwrite existing results")

    # 7. adoption (RQ1)
    p_adopt = subparsers.add_parser("adoption", help="RQ1 — ASPA adoption & Composability Waterfall")
    p_adopt.add_argument("--date", type=str, default="2026-09-01", help="Snapshot date (YYYY-MM-DD)")
    p_adopt.add_argument("--collector", type=str, default="rrc06", help="Collector name")
    p_adopt.add_argument("--export", type=str, default=None, help="Optional JSON output path")

    # 8. correctness (RQ2)
    p_corr = subparsers.add_parser("correctness", help="RQ2 — Record completeness & false-invalid rate")
    p_corr.add_argument("--date", type=str, default="2026-09-01", help="Snapshot date (YYYY-MM-DD)")
    p_corr.add_argument("--collector", type=str, default="rrc06", help="Collector name")
    p_corr.add_argument("--top", type=int, default=20, help="Top N omitted providers")
    p_corr.add_argument("--export", type=str, default=None, help="Optional JSON output path")

    # 9. counterfactual (RQ3)
    p_cf = subparsers.add_parser("counterfactual", help="RQ3 — Synthetic core adoption simulations (S0–S3)")
    p_cf.add_argument("--date", type=str, default="2026-09-01", help="Snapshot date (YYYY-MM-DD)")
    p_cf.add_argument("--collector", type=str, default="rrc06", help="Collector name")
    p_cf.add_argument("--scenarios", type=str, default="S0,S1,S2,S3", help="Comma-separated scenarios")
    p_cf.add_argument("--export", type=str, default=None, help="Optional JSON output path")

    # 10. incidents (RQ3)
    p_inc = subparsers.add_parser("incidents", help="RQ3 — Replay curated real incidents")
    p_inc.add_argument("--list", action="store_true", help="Print curated incident list and exit")
    p_inc.add_argument("--date", type=str, default="2026-09-01", help="Snapshot date for M-1 topology")
    p_inc.add_argument("--export", type=str, default=None, help="Optional JSON output path")

    # 11. regional (RQ4)
    p_reg = subparsers.add_parser("regional", help="RQ4 — Topological Inversion & country transit gaps")
    p_reg.add_argument("--date", type=str, default="2026-09-01", help="Snapshot date (YYYY-MM-DD)")
    p_reg.add_argument("--country", type=str, default="IN", help="ISO-3166 alpha-2 country code")
    p_reg.add_argument("--top", type=int, default=15, help="Top N networks by customer cone")
    p_reg.add_argument("--export", type=str, default=None, help="Optional JSON output path")

    # 12. longitudinal
    p_long = subparsers.add_parser("longitudinal", help="Aggregate across validated snapshot dates")
    p_long.add_argument("--dates", type=str, default=None, help="Comma-separated dates (auto-discovers if omitted)")
    p_long.add_argument("--collector", type=str, default="rrc06", help="Collector name")
    p_long.add_argument("--csv", type=str, default=None, help="Export CSV path")
    p_long.add_argument("--export", type=str, default=None, help="Export JSON path")

    # 13. report
    p_rep = subparsers.add_parser("report", help="Generate all seven publication figures into figures/")
    p_rep.add_argument("--json-dir", type=str, default="web/public/data", help="Directory of exported JSONs")
    p_rep.add_argument("--figures-dir", type=str, default="figures", help="Output directory for figures")
    p_rep.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD, 'latest', or 'today')")
    p_rep.add_argument("--collector", type=str, default="rrc06", help="Collector name")
    p_rep.add_argument("--country", type=str, default="IN", help="Focus country code")
    p_rep.add_argument("--sync", action="store_true", help="Ingest & validate today's (or --date's) live snapshot before plotting")
    p_rep.add_argument("--refresh", action="store_true", help="Force re-export of JSON analytics before plotting")

    # 14. export
    p_exp = subparsers.add_parser("export", help="Write static dashboard JSON into web/public/data/")
    p_exp.add_argument("--date", type=str, default="2026-09-01", help="Snapshot date (YYYY-MM-DD)")
    p_exp.add_argument("--collector", type=str, default="rrc06", help="Single collector for live site")
    p_exp.add_argument("--out-dir", type=str, default="web/public/data", help="Output JSON directory")
    p_exp.add_argument("--country", type=str, default="IN", help="Focus country code")

    # 15. reproduce
    p_repr = subparsers.add_parser("reproduce", help="Re-derive baseline date and check against fixtures")
    p_repr.add_argument("--fixture", type=str, default="tests/fixtures/reproduce_small.json", help="Fixture path")
    p_repr.add_argument("--skip-pipeline", action="store_true", help="Verify stored tables without re-downloading")
    p_repr.add_argument("--update-fixture", action="store_true", help="Overwrite fixture with current run counts")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )

    cfg_path = find_config_path(args.config)
    cfg = load_config(cfg_path)
    data_dir = Path(cfg.get("data_dir", "data"))
    raw_dir = Path(cfg.get("raw_dir", data_dir / "raw"))
    configured_collectors = cfg.get("collectors", DEFAULT_COLLECTORS)

    cmd = args.command

    if cmd == "version":
        print(f"bgpshield {__version__}")
        return 0

    if cmd == "ingest-rpki":
        if args.date_from and args.date_to:
            step = int(args.every.rstrip("d"))
            dates = expand_date_range(args.date_from, args.date_to, step_days=step)
            for d in dates:
                ingest_rpki(d, data_dir, raw_dir, force=args.force)
        else:
            ingest_rpki(args.date, data_dir, raw_dir, force=args.force)
        return 0

    if cmd == "ingest-bgp":
        cols = args.collectors.split(",") if args.collectors else configured_collectors
        for col in cols:
            ingest_bgp(args.date, col.strip(), data_dir, raw_dir, limit=args.limit, force=args.force)
        return 0

    if cmd == "ingest-meta":
        ingest_meta(args.month, data_dir, raw_dir, skip_asrank=args.skip_asrank, force=args.force)
        return 0

    if cmd == "validate":
        cols = args.collectors.split(",") if args.collectors else configured_collectors
        for col in cols:
            run_validation(args.date, col.strip(), data_dir, limit=args.limit, force=args.force)
        return 0

    if cmd == "detect":
        cols = args.collectors.split(",") if args.collectors else configured_collectors
        for col in cols:
            run_detection(args.date, col.strip(), data_dir, limit=args.limit, force=args.force)
        return 0

    if cmd == "adoption":
        res = analyze_adoption(
            args.date,
            args.collector,
            data_dir,
            export_json_path=Path(args.export) if args.export else None,
        )
        print(json.dumps(res, indent=2))
        return 0

    if cmd == "correctness":
        res = analyze_correctness(
            args.date,
            args.collector,
            data_dir,
            top_n=args.top,
            export_json_path=Path(args.export) if args.export else None,
        )
        print(json.dumps(res, indent=2))
        return 0

    if cmd == "counterfactual":
        scen_list = [s.strip() for s in args.scenarios.split(",")]
        res = run_counterfactual(
            args.date,
            args.collector,
            data_dir,
            scenarios=scen_list,
            export_json_path=Path(args.export) if args.export else None,
        )
        print(json.dumps(res, indent=2))
        return 0

    if cmd == "incidents":
        incidents = load_incidents_config()
        if args.list:
            for inc in incidents:
                print(f"{inc['id']:<20} | {inc['date']} | {inc['name']}")
            return 0
        prev_month = get_previous_month(args.date[:7])
        rel_path = data_dir / "as_rel" / f"month={prev_month}" / "relationships.parquet"
        aspas_path = data_dir / "aspas" / f"date={args.date}" / "aspas.parquet"
        rel_map = load_caida_relationships(rel_path)
        aspa_dict = None
        if aspas_path.exists():
            from bgpshield.ingest.rpki import load_aspa_dict
            aspa_dict = load_aspa_dict(aspas_path)
        summary = replay_all_incidents(
            incidents,
            rel_map,
            aspa_dict,
            export_json_path=Path(args.export) if args.export else None,
        )
        print(json.dumps(summary, indent=2))
        return 0

    if cmd == "regional":
        res = analyze_regional(
            args.date,
            data_dir,
            country=args.country,
            top_n=args.top,
            export_json_path=Path(args.export) if args.export else None,
        )
        print(json.dumps(res, indent=2))
        return 0

    if cmd == "longitudinal":
        if args.dates:
            dates = [d.strip() for d in args.dates.split(",")]
        else:
            aspa_root = data_dir / "aspa_results"
            dates = (
                sorted(p.name.split("=", 1)[1] for p in aspa_root.glob("date=*"))
                if aspa_root.exists()
                else []
            )
        series = analyze_longitudinal(
            dates,
            args.collector,
            data_dir,
            export_csv_path=Path(args.csv) if args.csv else None,
            export_json_path=Path(args.export) if args.export else None,
        )
        print(json.dumps(series, indent=2))
        return 0

    if cmd == "report":
        target_date: Optional[str] = args.date
        if args.sync:
            if target_date in (None, "latest", "today"):
                target_date = datetime.now().strftime("%Y-%m-%d")
            logger.info("Syncing live data for %s (%s)...", target_date, args.collector)
            ingest_rpki(target_date, data_dir, raw_dir)
            ingest_meta(target_date[:7], data_dir, raw_dir)
            ingest_bgp(target_date, args.collector, data_dir, raw_dir)
            run_validation(target_date, args.collector, data_dir)
            run_detection(target_date, args.collector, data_dir)
        generated = generate_all_reports(
            json_dir=Path(args.json_dir),
            figures_dir=Path(args.figures_dir),
            data_dir=data_dir,
            snapshot_date=target_date,
            collector=args.collector,
            country=args.country,
            force_refresh=args.refresh or args.sync,
        )
        for p in generated:
            print(f"Generated: {p}")
        return 0

    if cmd == "export":
        export_dashboard_data(
            args.date,
            args.collector,
            data_dir,
            out_dir=Path(args.out_dir),
            country=args.country,
        )
        return 0

    if cmd == "reproduce":
        passed, _ = run_reproduce(
            data_dir=data_dir,
            raw_cache_dir=raw_dir,
            fixture_path=Path(args.fixture),
            skip_pipeline=args.skip_pipeline,
            update_fixture=args.update_fixture,
        )
        return 0 if passed else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())