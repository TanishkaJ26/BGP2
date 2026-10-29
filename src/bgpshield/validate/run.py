"""
src/bgpshield/validate/run.py
Batch validation runner executing RFC 6811 (ROV) and ASPA state machines
over ingested partitioned BGP routes.
"""

import logging
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
import pyarrow as pa
import pyarrow.parquet as pq

from bgpshield.ingest.rpki import load_aspa_dict
from bgpshield.validate.aspa import PathState, verify_aspa_path
from bgpshield.validate.rov import RovEngine, RovState

logger = logging.getLogger(__name__)

ROV_RESULT_SCHEMA = pa.schema([
    ("date", pa.string()),
    ("collector", pa.string()),
    ("prefix", pa.string()),
    ("origin_asn", pa.int64()),
    ("rov_state", pa.string()),
])

ASPA_RESULT_SCHEMA = pa.schema([
    ("date", pa.string()),
    ("collector", pa.string()),
    ("prefix", pa.string()),
    ("peer_asn", pa.int64()),
    ("origin_asn", pa.int64()),
    ("path_length", pa.int32()),
    ("aspa_state", pa.string()),
    ("has_publisher_on_path", pa.bool_()),
    ("has_adjacent_publishers", pa.bool_()),
])


def check_publisher_characteristics(
    path: List[int], aspas: Dict[int, Set[int]]
) -> Tuple[bool, bool]:
    """
    Computes composability waterfall metrics for a single normalized origin-first path:
    - has_publisher_on_path: whether any AS on the path has an ASPA record.
    - has_adjacent_publishers: whether at least two adjacent ASes both publish records.
    """
    has_pub = False
    has_adj = False
    N = len(path)

    for i, asn in enumerate(path):
        if asn in aspas and aspas[asn]:
            has_pub = True
            if i + 1 < N:
                next_asn = path[i + 1]
                if next_asn in aspas and aspas[next_asn]:
                    has_adj = True

    return has_pub, has_adj


def run_validation(
    date_str: str,
    collector: str,
    data_dir: Path,
    limit: Optional[int] = None,
    force: bool = False,
) -> Tuple[Path, Path]:
    """
    Loads routes and cryptographic tables, executes ROV and ASPA, and writes Parquet tables.
    """
    data_dir = Path(data_dir)
    routes_path = data_dir / "routes" / f"date={date_str}" / f"collector={collector}" / "routes.parquet"
    vrps_path = data_dir / "vrps" / f"date={date_str}" / "vrps.parquet"
    aspas_path = data_dir / "aspas" / f"date={date_str}" / "aspas.parquet"

    rov_out = data_dir / "rov_results" / f"date={date_str}" / f"collector={collector}" / "rov_results.parquet"
    aspa_out = data_dir / "aspa_results" / f"date={date_str}" / f"collector={collector}" / "aspa_results.parquet"

    if rov_out.exists() and aspa_out.exists() and not force:
        logger.info("Validation tables already exist for %s on %s", date_str, collector)
        return rov_out, aspa_out

    if not routes_path.exists():
        raise FileNotFoundError(f"Routes file missing: {routes_path}")
    if not vrps_path.exists():
        raise FileNotFoundError(f"VRPs file missing: {vrps_path}")
    if not aspas_path.exists():
        raise FileNotFoundError(f"ASPAs file missing: {aspas_path}")

    rov_out.parent.mkdir(parents=True, exist_ok=True)
    aspa_out.parent.mkdir(parents=True, exist_ok=True)

    # 1. Initialize evaluation engines
    logger.info("Loading ROV engine and ASPA attestations...")
    rov_engine = RovEngine()
    rov_engine.load_vrps_from_parquet(vrps_path)
    aspas_dict = load_aspa_dict(aspas_path)

    # 2. Stream evaluate routes in Parquet batches
    logger.info("Validating routes from %s...", routes_path)
    routes_file = pq.ParquetFile(routes_path)

    rov_records: List[Dict[str, str | int]] = []
    aspa_records: List[Dict[str, str | int | bool]] = []
    rov_writer: Optional[pq.ParquetWriter] = None
    aspa_writer: Optional[pq.ParquetWriter] = None

    total_evaluated = 0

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

            # A. ROV Evaluation
            rov_verdict = rov_engine.validate_origin(prefix, origin)
            rov_records.append({
                "date": date_str,
                "collector": collector,
                "prefix": prefix,
                "origin_asn": origin,
                "rov_state": rov_verdict.value,
            })

            # B. ASPA Evaluation
            if is_as_set:
                aspa_verdict = PathState.INVALID
                has_pub = False
                has_adj = False
            else:
                aspa_verdict = verify_aspa_path(path, aspas_dict)
                has_pub, has_adj = check_publisher_characteristics(path, aspas_dict)

            aspa_records.append({
                "date": date_str,
                "collector": collector,
                "prefix": prefix,
                "peer_asn": peer,
                "origin_asn": origin,
                "path_length": len(path),
                "aspa_state": aspa_verdict.value,
                "has_publisher_on_path": has_pub,
                "has_adjacent_publishers": has_adj,
            })

            total_evaluated += 1
            if limit is not None and total_evaluated >= limit:
                break

        # Flush batch to disk
        if len(rov_records) >= 50000:
            rov_tbl = pa.Table.from_pylist(rov_records, schema=ROV_RESULT_SCHEMA)
            aspa_tbl = pa.Table.from_pylist(aspa_records, schema=ASPA_RESULT_SCHEMA)

            if rov_writer is None:
                rov_writer = pq.ParquetWriter(rov_out, ROV_RESULT_SCHEMA, compression="snappy")
            if aspa_writer is None:
                aspa_writer = pq.ParquetWriter(aspa_out, ASPA_RESULT_SCHEMA, compression="snappy")

            rov_writer.write_table(rov_tbl)
            aspa_writer.write_table(aspa_tbl)
            rov_records.clear()
            aspa_records.clear()

        if limit is not None and total_evaluated >= limit:
            break

    # Final batch flush
    if rov_records:
        rov_tbl = pa.Table.from_pylist(rov_records, schema=ROV_RESULT_SCHEMA)
        aspa_tbl = pa.Table.from_pylist(aspa_records, schema=ASPA_RESULT_SCHEMA)

        if rov_writer is None:
            rov_writer = pq.ParquetWriter(rov_out, ROV_RESULT_SCHEMA, compression="snappy")
        if aspa_writer is None:
            aspa_writer = pq.ParquetWriter(aspa_out, ASPA_RESULT_SCHEMA, compression="snappy")

        rov_writer.write_table(rov_tbl)
        aspa_writer.write_table(aspa_tbl)

    if rov_writer:
        rov_writer.close()
    if aspa_writer:
        aspa_writer.close()

    logger.info("Validation complete: evaluated %d routes", total_evaluated)
    return rov_out, aspa_out