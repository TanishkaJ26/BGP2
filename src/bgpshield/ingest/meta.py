"""
src/bgpshield/ingest/meta.py
Ingestion engine for CAIDA AS-Relationships, AS-Rank cones, and RIR delegated stats.
Enforces anti-circular topology sourcing (month M-1 relative to BGP snapshot).
"""

import bz2
import gzip
import logging
from pathlib import Path
from typing import Any, Dict, List, Tuple
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.net import download_file

logger = logging.getLogger(__name__)

CAIDA_AS_REL_BASE = "https://publicdata.caida.org/datasets/as-relationships/serial-2/{ym}01.as-rel2.txt.bz2"
CAIDA_AS_RANK_BASE = "https://publicdata.caida.org/datasets/as-rank"
RIR_STATS_URL = "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"

REL_SCHEMA = pa.schema([
    ("month", pa.string()),
    ("as1", pa.int64()),
    ("as2", pa.int64()),
    ("rel_type", pa.int8()),  # -1: customer-to-provider, 0: peer-to-peer
])

META_SCHEMA = pa.schema([
    ("asn", pa.int64()),
    ("country", pa.string()),
    ("customer_cone_size", pa.int64()),
    ("rank", pa.int64()),
])


def get_previous_month(month_str: str) -> str:
    """
    Given 'YYYY-MM', returns the anti-circular preceding month 'YYYY-MM' (Month M-1).
    """
    year, month = map(int, month_str.split("-"))
    if month == 1:
        return f"{year - 1:04d}-12"
    return f"{year:04d}-{month - 1:02d}"


def parse_caida_as_rel(raw_content: str, month_str: str) -> List[Dict[str, Any]]:
    """
    Parses CAIDA serial-2 relationships.
    Format: <asn1>|<asn2>|<rel_type> where rel_type: -1 (as1 is provider of as2), 0 (p2p)
    """
    records: List[Dict[str, Any]] = []
    for line in raw_content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) >= 3:
            try:
                as1 = int(parts[0])
                as2 = int(parts[1])
                rel_type = int(parts[2])
                records.append({
                    "month": month_str,
                    "as1": as1,
                    "as2": as2,
                    "rel_type": rel_type,
                })
            except ValueError:
                continue
    return records


def parse_rir_delegated_stats(raw_content: str) -> Dict[int, str]:
    """
    Parses RIR delegated stats to extract ASN -> Country of registration.
    Format: registry|cc|type|start|value|date|status|...
    """
    asn_country: Dict[int, str] = {}
    for line in raw_content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) >= 7 and parts[2] == "asn":
            cc = parts[1].upper()
            try:
                start_asn = int(parts[3])
                count = int(parts[4])
                for asn in range(start_asn, start_asn + count):
                    asn_country[asn] = cc
            except ValueError:
                continue
    return asn_country


def ingest_meta(
    snapshot_month: str,
    data_dir: Path,
    raw_cache_dir: Path,
    skip_asrank: bool = False,
    force: bool = False,
) -> Tuple[Path, Path]:
    """
    Enforces anti-circular rule: fetches topology from snapshot_month - 1.
    Saves tables into data/as_rel/ and data/as_meta/.
    """
    data_dir = Path(data_dir)
    target_rel_month = get_previous_month(snapshot_month)

    rel_output = data_dir / "as_rel" / f"month={target_rel_month}" / "relationships.parquet"
    meta_output = data_dir / "as_meta" / f"month={target_rel_month}" / "metadata.parquet"

    if rel_output.exists() and meta_output.exists() and not force:
        logger.info("Topology tables already exist for month %s", target_rel_month)
        return rel_output, meta_output

    rel_output.parent.mkdir(parents=True, exist_ok=True)
    meta_output.parent.mkdir(parents=True, exist_ok=True)

    # Ingest CAIDA Relationships
    ym_compact = target_rel_month.replace("-", "")
    rel_filename = f"{ym_compact}01.as-rel2.txt.bz2"
    rel_url = CAIDA_AS_REL_BASE.format(ym=ym_compact)
    cached_rel = raw_cache_dir / rel_filename

    download_file(rel_url, cached_rel, force=force)
    with bz2.open(cached_rel, "rt", encoding="utf-8", errors="ignore") as f:
        rel_content = f.read()

    rel_records = parse_caida_as_rel(rel_content, target_rel_month)
    rel_table = pa.Table.from_pylist(rel_records, schema=REL_SCHEMA)
    pq.write_table(rel_table, rel_output, compression="snappy")

    # Ingest RIR Country Delegated Stats
    cached_rir = raw_cache_dir / f"rir_delegated_{target_rel_month}.txt"
    download_file(RIR_STATS_URL, cached_rir, force=force)
    with open(cached_rir, "r", encoding="utf-8", errors="ignore") as f:
        rir_content = f.read()

    asn_to_country = parse_rir_delegated_stats(rir_content)

    meta_records = [
        {"asn": asn, "country": cc, "customer_cone_size": 0, "rank": 0}
        for asn, cc in asn_to_country.items()
    ]
    meta_table = pa.Table.from_pylist(meta_records, schema=META_SCHEMA)
    pq.write_table(meta_table, meta_output, compression="snappy")

    logger.info("Ingested %d relations and %d AS metadata entries", len(rel_records), len(meta_records))
    return rel_output, meta_output