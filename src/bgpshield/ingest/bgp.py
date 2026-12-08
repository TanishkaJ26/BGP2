"""
src/bgpshield/ingest/bgp.py
Streaming ingestion engine for binary BGP MRT RIB table dumps (RFC 6396).
Normalizes raw wire paths (receiver-first) to origin-first using bgpshield.paths.
"""

import logging
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
import mrtparse
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.net import download_file
from bgpshield.paths import normalize_as_path

logger = logging.getLogger(__name__)

ROUTE_SCHEMA = pa.schema([
    ("date", pa.string()),
    ("collector", pa.string()),
    ("prefix", pa.string()),
    ("peer_asn", pa.int64()),
    ("as_path", pa.list_(pa.int64())),  # Stored Origin-First: AS(1) -> AS(N)
    ("origin_asn", pa.int64()),
    ("path_length", pa.int32()),
    ("is_invalid_as_set", pa.bool_()),
])

COLLECTOR_URL_TEMPLATES = {
    "rrc06": "https://data.ris.ripe.net/rrc06/{year}.{month}/bview.{year}{month}{day}.0000.gz",
    "rrc00": "https://data.ris.ripe.net/rrc00/{year}.{month}/bview.{year}{month}{day}.0000.gz",
    "rrc23": "https://data.ris.ripe.net/rrc23/{year}.{month}/bview.{year}{month}{day}.0000.gz",
    "route-views2": "http://archive.routeviews.org/bgpdata/{year}.{month}/RIBS/rib.{year}{month}{day}.0000.bz2",
    "route-views.sg": "http://archive.routeviews.org/route-views.sg/bgpdata/{year}.{month}/RIBS/rib.{year}{month}{day}.0000.bz2",
    "route-views.sydney": "http://archive.routeviews.org/route-views.sydney/bgpdata/{year}.{month}/RIBS/rib.{year}{month}{day}.0000.bz2",
}


def get_collector_url(collector: str, date_str: str) -> str:
    """Constructs the archive download URL for a given collector and date."""
    if collector not in COLLECTOR_URL_TEMPLATES:
        raise ValueError(f"Unknown collector: {collector}")
    year, month, day = date_str.split("-")
    template = COLLECTOR_URL_TEMPLATES[collector]
    return template.format(year=year, month=month, day=day)


def _extract_type_code(type_field: Any) -> Optional[int]:
    """Extracts integer type code from mrtparse type dicts ({2: 'AS_PATH'} or {'value': 2})."""
    if isinstance(type_field, int):
        return type_field
    if isinstance(type_field, dict):
        if "value" in type_field and isinstance(type_field["value"], int):
            return type_field["value"]
        # mrtparse >= 2.0 format: {2: 'AS_PATH'}
        for k in type_field.keys():
            if isinstance(k, int):
                return k
    return None


def parse_mrt_entry(entry: Any, date_str: str, collector: str) -> Iterator[Dict[str, Any]]:
    """
    Parses a single TABLE_DUMP_V2 RIB entry from mrtparse.
    Extracts prefix, peer, and applies origin-first path normalization.
    """
    data = entry.data
    if not isinstance(data, dict) or "rib_entries" not in data:
        return

    prefix = f"{data.get('prefix')}/{data.get('length')}"
    peer_entries = data.get("rib_entries", [])

    for p_entry in peer_entries:
        as_path_raw: List[int] = []
        has_as_set = False

        for attr in p_entry.get("path_attributes", []):
            attr_code = _extract_type_code(attr.get("type"))
            if attr_code == 2:  # BGP Path Attribute 2 = AS_PATH
                for seg in attr.get("value", []):
                    seg_code = _extract_type_code(seg.get("type"))
                    # Type 1 = AS_SET, Type 2 = AS_SEQUENCE
                    if seg_code == 1:
                        has_as_set = True
                    elif seg_code == 2:
                        for asn in seg.get("value", []):
                            if isinstance(asn, int):
                                as_path_raw.append(asn)
                            elif isinstance(asn, str) and asn.isdigit():
                                as_path_raw.append(int(asn))

        # Normalize receiver-first wire path to origin-first & collapse prepends
        norm_path, is_invalid = normalize_as_path(as_path_raw, has_as_set=has_as_set)

        if not norm_path and not is_invalid:
            continue

        origin_asn = norm_path[0] if norm_path else -1

        yield {
            "date": date_str,
            "collector": collector,
            "prefix": prefix,
            "peer_asn": norm_path[-1] if norm_path else -1,
            "as_path": norm_path,
            "origin_asn": origin_asn,
            "path_length": len(norm_path),
            "is_invalid_as_set": is_invalid,
        }


def ingest_bgp(
    date_str: str,
    collector: str,
    data_dir: Path,
    raw_cache_dir: Path,
    limit: Optional[int] = None,
    force: bool = False,
) -> Path:
    """
    Streams and partitions BGP routes for a specific collector into Parquet.
    Writes to: data/routes/date=YYYY-MM-DD/collector=X/routes.parquet
    """
    data_dir = Path(data_dir)
    target_parquet = data_dir / "routes" / f"date={date_str}" / f"collector={collector}" / "routes.parquet"

    if target_parquet.exists() and not force:
        logger.info("Routes table already exists for %s on %s", date_str, collector)
        return target_parquet

    target_parquet.parent.mkdir(parents=True, exist_ok=True)

    url = get_collector_url(collector, date_str)
    ext = ".bz2" if url.endswith(".bz2") else ".gz"
    raw_file = raw_cache_dir / f"bgp_{collector}_{date_str}{ext}"

    download_file(url, raw_file, force=force)

    # Stream parse MRT entries
    records: List[Dict[str, Any]] = []
    writer: Optional[pq.ParquetWriter] = None
    count = 0

    reader = mrtparse.Reader(str(raw_file))
    for entry in reader:
        for route in parse_mrt_entry(entry, date_str, collector):
            records.append(route)
            count += 1

            # Flush in batches of 50,000 to keep memory footprint flat
            if len(records) >= 50000:
                table = pa.Table.from_pylist(records, schema=ROUTE_SCHEMA)
                if writer is None:
                    writer = pq.ParquetWriter(target_parquet, ROUTE_SCHEMA, compression="snappy")
                writer.write_table(table)
                records.clear()

            if limit is not None and count >= limit:
                break
        if limit is not None and count >= limit:
            break

    # Final flush
    if records:
        table = pa.Table.from_pylist(records, schema=ROUTE_SCHEMA)
        if writer is None:
            writer = pq.ParquetWriter(target_parquet, ROUTE_SCHEMA, compression="snappy")
        writer.write_table(table)

    if writer:
        writer.close()
    else:
        empty_table = pa.Table.from_batches([], schema=ROUTE_SCHEMA)
        pq.write_table(empty_table, target_parquet, compression="snappy")

    logger.info("Ingested %d routes for collector %s on %s", count, collector, date_str)
    return target_parquet