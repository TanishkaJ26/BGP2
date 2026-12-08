"""
src/bgpshield/dates.py
Dynamic UTC date resolution for live daily RPKI and BGP archive snapshots.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional


def latest_available_utc_date() -> str:
    """
    Returns yesterday's UTC date (YYYY-MM-DD), ensuring all 5 RIPE RPKI TAL
    dumps and RouteViews/RIS 00:00 UTC RIB snapshots are finalized on the servers.
    """
    dt = datetime.now(timezone.utc) - timedelta(days=1)
    return dt.strftime("%Y-%m-%d")


def resolve_snapshot_date(date_arg: Optional[str], data_dir: Optional[Path] = None, prefer_local: bool = False) -> str:
    """
    Resolves 'latest' or None to a concrete YYYY-MM-DD string.
    - If prefer_local=True (used by offline read commands when already synced),
      picks the newest ingested date in data/routes/ if available, else yesterday UTC.
    - Otherwise returns yesterday UTC so ingestion commands fetch current data.
    """
    if date_arg and date_arg.lower() != "latest":
        return date_arg

    if prefer_local and data_dir is not None:
        routes_root = Path(data_dir) / "routes"
        if routes_root.exists():
            dates = sorted(
                p.name.split("=", 1)[1]
                for p in routes_root.iterdir()
                if p.is_dir() and p.name.startswith("date=")
            )
            if dates:
                return dates[-1]

    return latest_available_utc_date()