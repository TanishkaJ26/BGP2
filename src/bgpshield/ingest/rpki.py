"""
src/bgpshield/ingest/rpki.py
Ingestion engine for daily RPKI VRPs and ASPA attestation records.
Source archive: https://ftp.ripe.net/rpki/
"""

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.net import download_file

logger = logging.getLogger(__name__)

RIPE_RPKI_BASE_URL = "https://ftp.ripe.net/rpki"


def get_rpki_archive_url(date_str: str) -> str:
    """
    Constructs the standard daily RPKI validator JSON dump URL.
    Format: YYYY/MM/DD/repo-YYYYMMDD.json or validator-YYYYMMDD.json
    """
    year, month, day = date_str.split("-")
    filename = f"repo-{year}{month}{day}T000000Z.json"
    return f"{RIPE_RPKI_BASE_URL}/ripencc.tal/{year}/{month}/{day}/{filename}"


def parse_rpki_payload(
    json_data: Dict[str, Any], date_str: str
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Parses raw RPKI validator JSON into structured VRP and ASPA records.
    """
    vrp_records: List[Dict[str, Any]] = []
    aspa_records: List[Dict[str, Any]] = []

    # 1. Parse VRPs (Route Origin Authorizations)
    roas = json_data.get("roas", [])
    for roa in roas:
        prefix = roa.get("prefix")
        asn_str = str(roa.get("asn", "")).upper()
        max_len = roa.get("maxLength")

        if not prefix or not asn_str:
            continue

        try:
            origin_asn = int(asn_str.replace("AS", ""))
            vrp_records.append({
                "date": date_str,
                "prefix": prefix,
                "max_length": int(max_len) if max_len is not None else int(prefix.split("/")[1]),
                "origin_asn": origin_asn,
                "ta": roa.get("ta", "ripencc"),
            })
        except (ValueError, IndexError):
            continue

    # 2. Parse ASPA Objects (Customer-to-Provider signed sets)
    aspas = json_data.get("aspas", [])
    for item in aspas:
        customer_str = str(item.get("customer", item.get("customer_as", ""))).upper()
        providers = item.get("providers", item.get("provider_asns", []))

        if not customer_str:
            continue

        try:
            customer_as = int(customer_str.replace("AS", ""))
            provider_asns: List[int] = []
            for p in providers:
                if isinstance(p, dict):
                    p_asn = str(p.get("provider", "")).upper().replace("AS", "")
                else:
                    p_asn = str(p).upper().replace("AS", "")
                if p_asn.isdigit():
                    provider_asns.append(int(p_asn))

            aspa_records.append({
                "date": date_str,
                "customer_as": customer_as,
                "provider_asns": sorted(list(set(provider_asns))),
                "ta": item.get("ta", "ripencc"),
            })
        except (ValueError, AttributeError):
            continue

    return vrp_records, aspa_records


def save_as_parquet(records: List[Dict[str, Any]], output_path: Path, schema: pa.Schema) -> None:
    """Writes record dicts into a Parquet table with a fixed schema."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if not records:
        table = pa.Table.from_batches([], schema=schema)
    else:
        table = pa.Table.from_pylist(records, schema=schema)
    pq.write_table(table, output_path, compression="snappy")


# Schemas for partitioned storage
VRP_SCHEMA = pa.schema([
    ("date", pa.string()),
    ("prefix", pa.string()),
    ("max_length", pa.int32()),
    ("origin_asn", pa.int64()),
    ("ta", pa.string()),
])

ASPA_SCHEMA = pa.schema([
    ("date", pa.string()),
    ("customer_as", pa.int64()),
    ("provider_asns", pa.list_(pa.int64())),
    ("ta", pa.string()),
])


def ingest_rpki(date_str: str, data_dir: Path, raw_cache_dir: Path, force: bool = False) -> Tuple[Path, Path]:
    """
    Downloads and partitions RPKI VRP and ASPA data for a specific date.
    Writes:
      - data/vrps/date=YYYY-MM-DD/vrps.parquet
      - data/aspas/date=YYYY-MM-DD/aspas.parquet
    """
    data_dir = Path(data_dir)
    vrp_target = data_dir / "vrps" / f"date={date_str}" / "vrps.parquet"
    aspa_target = data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"

    if vrp_target.exists() and aspa_target.exists() and not force:
        logger.info("RPKI tables already exist for %s", date_str)
        return vrp_target, aspa_target

    url = get_rpki_archive_url(date_str)
    raw_file = raw_cache_dir / f"rpki_{date_str}.json"

    download_file(url, raw_file, force=force)

    with open(raw_file, "r", encoding="utf-8") as f:
        payload = json.load(f)

    vrps, aspas = parse_rpki_payload(payload, date_str)

    save_as_parquet(vrps, vrp_target, VRP_SCHEMA)
    save_as_parquet(aspas, aspa_target, ASPA_SCHEMA)

    logger.info("Ingested %d VRPs and %d ASPA records for %s", len(vrps), len(aspas), date_str)
    return vrp_target, aspa_target


def load_aspa_dict(aspa_parquet_path: Path) -> Dict[int, Set[int]]:
    """
    Helper function to load an ASPA Parquet table directly into an in-memory
    mapping: customer_asn -> set(provider_asns) for verify_aspa_path().
    """
    table = pq.read_table(aspa_parquet_path)
    aspa_dict: Dict[int, Set[int]] = {}
    pydict = table.to_pydict()

    for cust, provs in zip(pydict["customer_as"], pydict["provider_asns"]):
        aspa_dict[cust] = set(provs)

    return aspa_dict