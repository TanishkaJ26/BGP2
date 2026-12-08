"""
src/bgpshield/cli.py
Unified CLI entry point (`bgpshield`) dispatching all pipeline subcommands:
version, live, ingest-rpki, ingest-bgp, ingest-meta, validate, detect, adoption,
correctness, counterfactual, incidents, regional, longitudinal, report, export, reproduce.
"""

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timedelta, timezone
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


def latest_utc_snapshot_date() -> str:
    """
    Returns yesterday's UTC date (YYYY-MM-DD), ensuring all 5 RIPE RPKI TAL
    dumps and RouteViews/RIS 00:00 UTC RIB snapshots are finalized on servers.
    """
    return (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")


def resolve_date(
    date_arg: Optional[str],
    data_dir: Optional[Path] = None,
    prefer_local: bool = False,
) -> str:
    """
    Resolves 'latest', 'today', or None into a concrete YYYY-MM-DD string.
    - When prefer_local=True, returns the newest ingested snapshot date in
      data/routes/ if available; otherwise falls back to latest_utc_snapshot_date().
    - When prefer_local=False, returns latest_utc_snapshot_date() so ingestion
      commands always fetch current live data.
    """
    if date_arg and date_arg.lower() not in ("latest", "today"):
        return date_arg

    if prefer_local and data_dir is not None:
        routes_root = Path(data_dir) / "routes"
        if routes_root.exists():
            ingested_dates = sorted(
                p.name.split("=", 1)[1]
                for p in routes_root.iterdir()
                if p.is_dir() and p.name.startswith("date=")
            )
            if ingested_dates:
                return ingested_dates[-1]

    return latest_utc_snapshot_date()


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


def run_live_pipeline(
    target_date: str,
    collectors: List[str],
    primary_collector: str,
    data_dir: Path,
    raw_dir: Path,
    country: str = "IN",
    json_dir: Path = Path("web/public/data"),
    figures_dir: Path = Path("figures"),
    limit: Optional[int] = None,
    force: bool = False,
) -> List[Path]:
    """
    Executes the full live pipeline end-to-end for `target_date`:
    ingest-rpki -> ingest-meta (M-1) -> ingest-bgp -> validate -> detect ->
    longitudinal -> export -> report.
    """
    logger.info("Running full live BGPShield pipeline for %s...", target_date)
    ingest_rpki(target_date, data_dir, raw_dir, force=force)
    ingest_meta(target_date[:7], data_dir, raw_dir, force=force)

    for col in collectors:
        c = col.strip()
        ingest_bgp(target_date, c, data_dir, raw_dir, limit=limit, force=force)
        run_validation(target_date, c, data_dir, limit=limit, force=force)
        run_detection(target_date, c, data_dir, limit=limit, force=force)

    # Update longitudinal time series across all validated dates on disk
    aspa_root = data_dir / "aspa_results"
    all_dates = (
        sorted(p.name.split("=", 1)[1] for p in aspa_root.glob("date=*"))
        if aspa_root.exists()
        else [target_date]
    )
    json_dir.mkdir(parents=True, exist_ok=True)
    analyze_longitudinal(
        all_dates,
        primary_collector,
        data_dir,
        export_json_path=json_dir / "longitudinal.json",
    )

    export_dashboard_data(
        target_date,
        primary_collector,
        data_dir,
        out_dir=json_dir,
        country=country,
    )
    return generate_all_reports(
        json_dir=json_dir,
        figures_dir=figures_dir,
        data_dir=data_dir,
    )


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

    # 2. live (End-to-end current data refresh)
    p_live = subparsers.add_parser(
        "live",
        help="Ingest latest RPKI/BGP/CAIDA data, validate, export JSONs, and render all 7 figures",
    )
    p_live.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD or 'latest')")
    p_live.add_argument("--collector", type=str, default="rrc06", help="Primary collector (default: rrc06)")
    p_live.add_argument("--collectors", type=str, default=None, help="Comma-separated collectors (default: --collector)")
    p_live.add_argument("--country", type=str, default="IN", help="Focus country code (default: IN)")
    p_live.add_argument("--limit", type=int, default=None, help="Max routes per collector (smoke runs)")
    p_live.add_argument("--force", action="store_true", help="Force re-download and overwrite cached files")

    # 3. ingest-rpki
    p_rpki = subparsers.add_parser("ingest-rpki", help="Download RPKI validator output into vrps & aspas")
    p_rpki.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD or 'latest')")
    p_rpki.add_argument("--from", dest="date_from", type=str, default=None, help="Backfill start date")
    p_rpki.add_argument("--to", dest="date_to", type=str, default=None, help="Backfill end date")
    p_rpki.add_argument("--every", type=str, default="7d", help="Backfill cadence (e.g., 7d)")
    p_rpki.add_argument("--force", action="store_true", help="Overwrite existing tables")

    # 4. ingest-bgp
    p_bgp = subparsers.add_parser("ingest-bgp", help="Ingest MRT routing-table dumps into routes")
    p_bgp.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD or 'latest')")
    p_bgp.add_argument("--collectors", type=str, default="rrc06", help="Comma-separated collectors")
    p_bgp.add_argument("--limit", type=int, default=None, help="Max routes per collector (smoke runs)")
    p_bgp.add_argument("--force", action="store_true", help="Overwrite existing tables")

    # 5. ingest-meta
    p_meta = subparsers.add_parser("ingest-meta", help="Build as_rel and as_meta tables for one month")
    p_meta.add_argument("--month", type=str, default="latest", help="Snapshot month (YYYY-MM or 'latest'; fetches M-1)")
    p_meta.add_argument("--skip-asrank", action="store_true", help="Skip slow AS Rank API walk")
    p_meta.add_argument("--force", action="store_true", help="Overwrite existing tables")

    # 6. validate
    p_val = subparsers.add_parser("validate", help="Run ROV and ASPA validation over stored routes")
    p_val.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD or 'latest')")
    p_val.add_argument("--collectors", type=str, default="rrc06", help="Comma-separated collectors")
    p_val.add_argument("--limit", type=int, default=None, help="Max routes to evaluate")
    p_val.add_argument("--force", action="store_true", help="Overwrite existing results")

    # 7. detect
    p_det = subparsers.add_parser("detect", help="Detect RFC 7908 route leaks in stored routes")
    p_det.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD or 'latest')")
    p_det.add_argument("--collectors", type=str, default="rrc06", help="Comma-separated collectors")
    p_det.add_argument("--limit", type=int, default=None, help="Max routes to evaluate")
    p_det.add_argument("--force", action="store_true", help="Overwrite existing results")

    # 8. adoption (RQ1)
    p_adopt = subparsers.add_parser("adoption", help="RQ1 — ASPA adoption & Composability Waterfall")
    p_adopt.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD or 'latest')")
    p_adopt.add_argument("--collector", type=str, default="rrc06", help="Collector name")
    p_adopt.add_argument("--export", type=str, default=None, help="Optional JSON output path")

    # 9. correctness (RQ2)
    p_corr = subparsers.add_parser("correctness", help="RQ2 — Record completeness & false-invalid rate")
    p_corr.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD or 'latest')")
    p_corr.add_argument("--collector", type=str, default="rrc06", help="Collector name")
    p_corr.add_argument("--top", type=int, default=20, help="Top N omitted providers")
    p_corr.add_argument("--export", type=str, default=None, help="Optional JSON output path")

    # 10. counterfactual (RQ3)
    p_cf = subparsers.add_parser("counterfactual", help="RQ3 — Synthetic core adoption simulations (S0–S3)")
    p_cf.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD or 'latest')")
    p_cf.add_argument("--collector", type=str, default="rrc06", help="Collector name")
    p_cf.add_argument("--scenarios", type=str, default="S0,S1,S2,S3", help="Comma-separated scenarios")
    p_cf.add_argument("--export", type=str, default=None, help="Optional JSON output path")

    # 11. incidents (RQ3)
    p_inc = subparsers.add_parser("incidents", help="RQ3 — Replay curated real incidents")
    p_inc.add_argument("--list", action="store_true", help="Print curated incident list and exit")
    p_inc.add_argument("--date", type=str, default="latest", help="Snapshot date for M-1 topology")
    p_inc.add_argument("--export", type=str, default=None, help="Optional JSON output path")

    # 12. regional (RQ4)
    p_reg = subparsers.add_parser("regional", help="RQ4 — Topological Inversion & country transit gaps")
    p_reg.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD or 'latest')")
    p_reg.add_argument("--country", type=str, default="IN", help="ISO-3166 alpha-2 country code")
    p_reg.add_argument("--top", type=int, default=15, help="Top N networks by customer cone")
    p_reg.add_argument("--export", type=str, default=None, help="Optional JSON output path")

    # 13. longitudinal
    p_long = subparsers.add_parser("longitudinal", help="Aggregate across validated snapshot dates")
    p_long.add_argument("--dates", type=str, default=None, help="Comma-separated dates (auto-discovers if omitted)")
    p_long.add_argument("--collector", type=str, default="rrc06", help="Collector name")
    p_long.add_argument("--csv", type=str, default=None, help="Export CSV path")
    p_long.add_argument("--export", type=str, default=None, help="Export JSON path")

    # 14. report
    p_rep = subparsers.add_parser("report", help="Generate all seven publication figures into figures/")
    p_rep.add_argument("--json-dir", type=str, default="web/public/data", help="Directory of exported JSONs")
    p_rep.add_argument("--figures-dir", type=str, default="figures", help="Output directory for figures")
    p_rep.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD or 'latest')")
    p_rep.add_argument("--collector", type=str, default="rrc06", help="Collector name")
    p_rep.add_argument("--country", type=str, default="IN", help="Focus country code")
    p_rep.add_argument("--sync", action="store_true", help="Fetch & validate current live data before plotting")
    p_rep.add_argument("--refresh", action="store_true", help="Re-export JSON analytics from Parquet before plotting")

    # 15. export
    p_exp = subparsers.add_parser("export", help="Write static dashboard JSON into web/public/data/")
    p_exp.add_argument("--date", type=str, default="latest", help="Snapshot date (YYYY-MM-DD or 'latest')")
    p_exp.add_argument("--collector", type=str, default="rrc06", help="Single collector for live site")
    p_exp.add_argument("--out-dir", type=str, default="web/public/data", help="Output JSON directory")
    p_exp.add_argument("--country", type=str, default="IN", help="Focus country code")

    # 16. reproduce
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

    if cmd == "live":
        target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=False)
        cols = args.collectors.split(",") if args.collectors else [args.collector]
        generated = run_live_pipeline(
            target_date=target_date,
            collectors=cols,
            primary_collector=args.collector,
            data_dir=data_dir,
            raw_dir=raw_dir,
            country=args.country,
            limit=args.limit,
            force=args.force,
        )
        print(f"Live pipeline completed for {target_date} ({args.collector}).")
        for p in generated:
            print(f"Generated: {p}")
        return 0

    if cmd == "ingest-rpki":
        if args.date_from and args.date_to:
            step = int(args.every.rstrip("d"))
            dates = expand_date_range(args.date_from, args.date_to, step_days=step)
            for d in dates:
                ingest_rpki(d, data_dir, raw_dir, force=args.force)
        else:
            target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=False)
            ingest_rpki(target_date, data_dir, raw_dir, force=args.force)
        return 0

    if cmd == "ingest-bgp":
        target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=False)
        cols = args.collectors.split(",") if args.collectors else configured_collectors
        for col in cols:
            ingest_bgp(target_date, col.strip(), data_dir, raw_dir, limit=args.limit, force=args.force)
        return 0

    if cmd == "ingest-meta":
        target_month = (
            latest_utc_snapshot_date()[:7]
            if not args.month or args.month.lower() in ("latest", "today")
            else args.month
        )
        ingest_meta(target_month, data_dir, raw_dir, skip_asrank=args.skip_asrank, force=args.force)
        return 0

    if cmd == "validate":
        target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=True)
        cols = args.collectors.split(",") if args.collectors else configured_collectors
        for col in cols:
            run_validation(target_date, col.strip(), data_dir, limit=args.limit, force=args.force)
        return 0

    if cmd == "detect":
        target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=True)
        cols = args.collectors.split(",") if args.collectors else configured_collectors
        for col in cols:
            run_detection(target_date, col.strip(), data_dir, limit=args.limit, force=args.force)
        return 0

    if cmd == "adoption":
        target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=True)
        res = analyze_adoption(
            target_date,
            args.collector,
            data_dir,
            export_json_path=Path(args.export) if args.export else None,
        )
        print(json.dumps(res, indent=2))
        return 0

    if cmd == "correctness":
        target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=True)
        res = analyze_correctness(
            target_date,
            args.collector,
            data_dir,
            top_n=args.top,
            export_json_path=Path(args.export) if args.export else None,
        )
        print(json.dumps(res, indent=2))
        return 0

    if cmd == "counterfactual":
        target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=True)
        scen_list = [s.strip() for s in args.scenarios.split(",")]
        res = run_counterfactual(
            target_date,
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
        target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=True)
        prev_month = get_previous_month(target_date[:7])
        rel_path = data_dir / "as_rel" / f"month={prev_month}" / "relationships.parquet"
        aspas_path = data_dir / "aspas" / f"date={target_date}" / "aspas.parquet"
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
        target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=True)
        res = analyze_regional(
            target_date,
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
        json_dir = Path(args.json_dir)
        figures_dir = Path(args.figures_dir)
        if args.sync:
            target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=False)
            generated = run_live_pipeline(
                target_date=target_date,
                collectors=[args.collector],
                primary_collector=args.collector,
                data_dir=data_dir,
                raw_dir=raw_dir,
                country=args.country,
                json_dir=json_dir,
                figures_dir=figures_dir,
            )
        else:
            target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=True)
            if args.refresh or not (json_dir / "aspa_adoption.json").exists():
                export_dashboard_data(
                    target_date,
                    args.collector,
                    data_dir,
                    out_dir=json_dir,
                    country=args.country,
                )
            generated = generate_all_reports(
                json_dir=json_dir,
                figures_dir=figures_dir,
                data_dir=data_dir,
            )
        for p in generated:
            print(f"Generated: {p}")
        return 0

    if cmd == "export":
        target_date = resolve_date(args.date, data_dir=data_dir, prefer_local=True)
        export_dashboard_data(
            target_date,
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