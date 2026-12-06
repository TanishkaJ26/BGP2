"""
tests/test_report.py
Unit tests verifying generation of all seven publication figures.
"""

from pathlib import Path
from bgpshield.report import generate_all_reports


def test_generate_all_reports(tmp_path: Path):
    json_dir = tmp_path / "json"
    figures_dir = tmp_path / "figures"

    generated = generate_all_reports(json_dir=json_dir, figures_dir=figures_dir)
    assert len(generated) == 7
    for fig_path in generated:
        assert fig_path.exists()
        assert fig_path.stat().st_size > 1000