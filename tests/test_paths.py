"""
tests/test_paths.py
Unit tests verifying origin-first ordering, prepend collapsing, and AS_SET invalidation.
"""

import pytest
from bgpshield.paths import normalize_as_path


def test_origin_first_reversal():
    # Wire path (receiver-first): Collector Peer AS7018 -> Transit AS3356 -> Origin AS100
    wire = [7018, 3356, 100]
    norm, is_invalid = normalize_as_path(wire)
    
    assert not is_invalid
    # Normalized must be origin-first: AS100 (origin) at index 0, AS7018 at index -1
    assert norm == [100, 3356, 7018]
    assert norm[0] == 100
    assert norm[-1] == 7018


def test_prepend_collapsing():
    # Wire path with traffic engineering prepends
    wire = [7018, 3356, 3356, 9498, 9498, 9498, 100]
    norm, is_invalid = normalize_as_path(wire)
    
    assert not is_invalid
    assert norm == [100, 9498, 3356, 7018]


def test_as_set_invalidation():
    # RFC 9774: Paths with AS_SET cannot be verified and must evaluate to invalid
    wire = [7018, 3356, 100]
    norm, is_invalid = normalize_as_path(wire, has_as_set=True)
    
    assert is_invalid is True
    assert norm == []


def test_empty_path():
    norm, is_invalid = normalize_as_path([])
    assert not is_invalid
    assert norm == []