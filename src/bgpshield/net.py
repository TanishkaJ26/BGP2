"""
src/bgpshield/net.py
Polite, retrying HTTP downloader with local disk caching and atomic file writes.
Pinning: Research measurement ethics and archive ingestion reliability.
"""

import logging
import os
import time
from pathlib import Path
from typing import Optional
import requests

logger = logging.getLogger(__name__)

DEFAULT_USER_AGENT = "BGPShield-Measurement/1.0 (+https://github.com/TanishkaJ26/BGP2; research measurement)"
DEFAULT_TIMEOUT = 60
DEFAULT_MAX_RETRIES = 5
DEFAULT_BASE_BACKOFF = 2.0


def download_file(
    url: str,
    dest_path: Path,
    user_agent: str = DEFAULT_USER_AGENT,
    max_retries: int = DEFAULT_MAX_RETRIES,
    timeout: int = DEFAULT_TIMEOUT,
    force: bool = False,
) -> Path:
    """
    Downloads a remote archive file to dest_path with local caching and atomic writes.

    Args:
        url: Direct HTTP/HTTPS download link.
        dest_path: Target Path where the file should reside on disk.
        user_agent: Descriptive HTTP User-Agent header.
        max_retries: Maximum attempts for transient network or rate-limit errors.
        timeout: Socket read timeout in seconds.
        force: If True, re-download even if already present in cache.

    Returns:
        Path to the completed, validated file on disk.
    """
    dest_path = Path(dest_path)

    # 1. Check disk cache: historical past dates never change
    if dest_path.exists() and not force:
        if dest_path.stat().st_size > 0:
            logger.debug("Cache hit: %s", dest_path)
            return dest_path

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = dest_path.with_name(f"{dest_path.name}.tmp")

    headers = {"User-Agent": user_agent}
    attempt = 0

    while attempt < max_retries:
        attempt += 1
        try:
            logger.info("Fetching %s (attempt %d/%d)", url, attempt, max_retries)
            response = requests.get(url, headers=headers, stream=True, timeout=timeout)

            # Handle rate limiting (429) or transient service unavailability (503)
            if response.status_code in (429, 503):
                retry_after_hdr = response.headers.get("Retry-After")
                if retry_after_hdr and retry_after_hdr.isdigit():
                    sleep_time = float(retry_after_hdr)
                else:
                    sleep_time = DEFAULT_BASE_BACKOFF * (2 ** (attempt - 1))
                logger.warning("HTTP %d received; backing off for %.1f s", response.status_code, sleep_time)
                time.sleep(sleep_time)
                continue

            response.raise_for_status()

            # Atomic write: stream to temp file first
            with open(temp_path, "wb") as f:
                for chunk in response.iter_content(chunk_size=1048576):  # 1 MB buffers
                    if chunk:
                        f.write(chunk)

            # Atomic rename once complete: ensures no truncated file is ever cached
            if temp_path.exists():
                os.replace(temp_path, dest_path)

            logger.info("Successfully downloaded: %s", dest_path)
            return dest_path

        except (requests.exceptions.RequestException, OSError) as err:
            logger.warning("Download failed on attempt %d: %s", attempt, err)
            if temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass

            if attempt >= max_retries:
                raise RuntimeError(f"Failed to download {url} after {max_retries} attempts: {err}") from err

            sleep_time = DEFAULT_BASE_BACKOFF * (2 ** (attempt - 1))
            time.sleep(sleep_time)

    raise RuntimeError(f"Exhausted retries for {url}")