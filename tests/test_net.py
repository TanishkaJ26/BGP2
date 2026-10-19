"""
tests/test_net.py
Unit tests verifying atomic writes, cache reuse, and backoff behavior.
"""

from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest
import requests
from bgpshield.net import download_file


def test_cache_reuse(tmp_path: Path):
    target = tmp_path / "cached_file.txt"
    target.write_text("already downloaded")

    # If file exists and size > 0, requests.get should not be called
    with patch("requests.get") as mock_get:
        res = download_file("http://example.com/file.txt", target)
        assert res == target
        mock_get.assert_not_called()


def test_atomic_download_success(tmp_path: Path):
    target = tmp_path / "download.txt"
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.iter_content.return_value = [b"chunk1", b"chunk2"]

    with patch("requests.get", return_value=mock_response):
        res = download_file("http://example.com/test.txt", target)
        assert res == target
        assert target.exists()
        assert target.read_bytes() == b"chunk1chunk2"
        # Verify temporary file is cleaned up after rename
        assert not target.with_name(f"{target.name}.tmp").exists()


def test_rate_limit_retry(tmp_path: Path):
    target = tmp_path / "retry.txt"

    mock_429 = MagicMock()
    mock_429.status_code = 429
    mock_429.headers = {"Retry-After": "0.01"}

    mock_200 = MagicMock()
    mock_200.status_code = 200
    mock_200.iter_content.return_value = [b"data"]

    with patch("requests.get", side_effect=[mock_429, mock_200]), patch("time.sleep") as mock_sleep:
        res = download_file("http://example.com/retry.txt", target, max_retries=3)
        assert res == target
        assert target.read_bytes() == b"data"
        assert mock_sleep.called