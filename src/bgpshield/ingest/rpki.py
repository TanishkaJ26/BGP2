"""
src/bgpshield/ingest/rpki.py
Ingestion engine for daily RPKI VRPs and ASPA attestation records.
Source archive: https://ftp.ripe.net/rpki/ (Routinator output.json.xz across all 5 TAs)
"""

import json
import logging
import lzma
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.net import download_file

logger = logging.getLogger(__name__)

RIPE_RPKI_BASE_URL = "https://ftp.ripe.net/rpki"
TRUST_ANCHORS = ("afrinic", "apnic", "arin", "lacnic", "ripencc")


def get_rpki_archive_url(date_str: str, ta: str = "ripencc") -> str:
    """
    Constructs the verified RIPE NCC daily Routinator JSON dump URL for a Trust Anchor.
    Format: https://ftp.ripe.net/rpki/{ta}.tal/YYYY/MM/DD/output.json.xz
    """
    year, month, day = date_str.split("-")
    return f"{RIPE_RPKI_BASE_URL}/{ta}.tal/{year}/{month}/{day}/output.json.xz"


def parse_rpki_payload(
    json_data: Dict[str, Any], date_str: str, default_ta: str = "ripencc"
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Parses raw Routinator RPKI JSON into structured VRP and ASPA records.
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
                "ta": roa.get("ta", default_ta),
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
                "ta": item.get("ta", default_ta),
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
    Downloads and partitions RPKI VRP and ASPA data across all 5 RIR Trust Anchors.
    Writes:
      - data/vrps/date=YYYY-MM-DD/vrps.parquet
      - data/aspas/date=YYYY-MM-DD/aspas.parquet
    """
    data_dir = Path(data_dir)
    raw_cache_dir = Path(raw_cache_dir)
    vrp_target = data_dir / "vrps" / f"date={date_str}" / "vrps.parquet"
    aspa_target = data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"

    if vrp_target.exists() and aspa_target.exists() and not force:
        logger.info("RPKI tables already exist for %s", date_str)
        return vrp_target, aspa_target

    all_vrps: List[Dict[str, Any]] = []
    all_aspas: List[Dict[str, Any]] = []

    for ta in TRUST_ANCHORS:
        url = get_rpki_archive_url(date_str, ta=ta)
        raw_file = raw_cache_dir / f"rpki_{date_str}_{ta}.json.xz"

        download_file(url, raw_file, force=force)

        with lzma.open(raw_file, "rt", encoding="utf-8") as f:
            payload = json.load(f)

        vrps, aspas = parse_rpki_payload(payload, date_str, default_ta=ta)
        all_vrps.extend(vrps)
        all_aspas.extend(aspas)

    save_as_parquet(all_vrps, vrp_target, VRP_SCHEMA)
    save_as_parquet(all_aspas, aspa_target, ASPA_SCHEMA)

    logger.info("Ingested %d VRPs and %d ASPA records for %s across %d TAs", len(all_vrps), len(all_aspas), date_str, len(TRUST_ANCHORS))
    return vrp_target, aspa_target


def load_aspa_dict(aspa_parquet_path: Path) -> Dict[int, Set[int]]:
    """
    Loads an ASPA Parquet table into an in-memory mapping:
    customer_asn -> union of provider_asns across all valid ASPA records (U-SPAS).
    """
    table = pq.read_table(aspa_parquet_path)
    aspa_dict: Dict[int, Set[int]] = {}
    pydict = table.to_pydict()

    for cust, provs in zip(pydict["customer_as"], pydict["provider_asns"]):
        if cust not in aspa_dict:
            aspa_dict[cust] = set()
        aspa_dict[cust].update(provs)

    return aspa_dict