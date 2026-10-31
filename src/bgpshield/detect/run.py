"""
src/bgpshield/detect/run.py
Batch execution runner for RFC 7908 valley-free route leak detection
over partitioned BGP routes using CAIDA AS-Relationships.
"""

import logging
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.detect.leaks import detect_valley_free_leak, load_caida_relationships
from bgpshield.ingest.meta import get_previous_month

logger = logging.getLogger(__name__)

LEAK_SCHEMA = pa.schema([
    ("date", pa.string()),
    ("collector", pa.string()),
    ("prefix", pa.string()),
    ("peer_asn", pa.int64()),
    ("origin_asn", pa.int64()),
    ("is_leak", pa.bool_()),
    ("leak_asn", pa.int64()),
    ("leak_reason", pa.string()),
])


def run_detection(
    date_str: str,
    collector: str,
    data_dir: Path,
    limit: Optional[int] = None,
    force: bool = False,
) -> Path:
    """
    Executes RFC 7908 valley-free route leak detection across ingested routes.
    Enforces anti-circular rule: topology is strictly loaded from snapshot month M-1.
    """
    data_dir = Path(data_dir)
    routes_path = data_dir / "routes" / f"date={date_str}" / f"collector={collector}" / "routes.parquet"
    
    # Enforce Anti-Circular Topology rule: month M-1 relative to BGP snapshot
    snapshot_month = date_str[:7]
    prev_month = get_previous_month(snapshot_month)
    rel_path = data_dir / "as_rel" / f"month={prev_month}" / "relationships.parquet"

    target_parquet = data_dir / "leaks" / f"date={date_str}" / f"collector={collector}" / "leaks.parquet"

    if target_parquet.exists() and not force:
        logger.info("Leak detection table already exists for %s on %s", date_str, collector)
        return target_parquet

    if not routes_path.exists():
        raise FileNotFoundError(f"Routes file missing: {routes_path}")
    if not rel_path.exists():
        raise FileNotFoundError(
            f"CAIDA topology missing for month {prev_month}: {rel_path}. Run ingest-meta first."
        )

    target_parquet.parent.mkdir(parents=True, exist_ok=True)

    # 1. Load CAIDA topological links
    logger.info("Loading CAIDA relationships for month %s (Anti-Circular M-1)...", prev_month)
    rel_map = load_caida_relationships(rel_path)

    # 2. Stream-evaluate routes in batches of 50,000
    logger.info("Detecting route leaks in %s...", routes_path)
    routes_file = pq.ParquetFile(routes_path)

    records: List[Dict[str, str | int | bool]] = []
    writer: Optional[pq.ParquetWriter] = None
    total_evaluated = 0
    total_leaks = 0

    for batch in routes_file.iter_batches(batch_size=50000):
        pydict = batch.to_pydict()
        prefixes = pydict["prefix"]
        origins = pydict["origin_asn"]
        peers = pydict["peer_asn"]
        paths = pydict["as_path"]
        is_as_set_list = pydict["is_invalid_as_set"]

        for i in range(len(prefixes)):
            prefix = prefixes[i]
            origin = origins[i]
            peer = peers[i]
            path = paths[i]
            is_as_set = is_as_set_list[i]

            if is_as_set or len(path) <= 2:
                is_leak, leak_as, leak_reason = False, -1, "none"
            else:
                is_leak_detected, identified_as, reason = detect_valley_free_leak(path, rel_map)
                if is_leak_detected:
                    is_leak = True
                    leak_as = identified_as if identified_as is not None else -1
                    leak_reason = reason if reason is not None else "valley_violation"
                    total_leaks += 1
                else:
                    is_leak, leak_as, leak_reason = False, -1, "none"

            records.append({
                "date": date_str,
                "collector": collector,
                "prefix": prefix,
                "peer_asn": peer,
                "origin_asn": origin,
                "is_leak": is_leak,
                "leak_asn": leak_as,
                "leak_reason": leak_reason,
            })

            total_evaluated += 1
            if limit is not None and total_evaluated >= limit:
                break

        # Flush chunk
        if len(records) >= 50000:
            tbl = pa.Table.from_pylist(records, schema=LEAK_SCHEMA)
            if writer is None:
                writer = pq.ParquetWriter(target_parquet, LEAK_SCHEMA, compression="snappy")
            writer.write_table(tbl)
            records.clear()

        if limit is not None and total_evaluated >= limit:
            break

    # Final flush
    if records:
        tbl = pa.Table.from_pylist(records, schema=LEAK_SCHEMA)
        if writer is None:
            writer = pq.ParquetWriter(target_parquet, LEAK_SCHEMA, compression="snappy")
        writer.write_table(tbl)

    if writer:
        writer.close()
    else:
        empty_table = pa.Table.from_batches([], schema=LEAK_SCHEMA)
        pq.write_table(empty_table, target_parquet, compression="snappy")

    logger.info("Leak detection complete: evaluated %d routes, flagged %d leaks", total_evaluated, total_leaks)
    return target_parquet