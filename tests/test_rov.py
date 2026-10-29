"""
tests/test_rov.py
Unit tests verifying RFC 6811 Route Origin Validation (Valid, Invalid, NotFound).
"""

from bgpshield.validate.rov import RovEngine, RovState


def test_rov_validation_states():
    rov = RovEngine()
    # ROA: 203.0.113.0/24 up to /24 authorized for AS100
    rov.add_vrp("203.0.113.0/24", 24, 100)
    # ROA: 198.51.100.0/22 up to /24 authorized for AS200
    rov.add_vrp("198.51.100.0/22", 24, 200)

    # 1. Valid origin match
    assert rov.validate_origin("203.0.113.0/24", 100) == RovState.VALID

    # 2. Valid more-specific within MaxLength
    assert rov.validate_origin("198.51.100.0/24", 200) == RovState.VALID

    # 3. Invalid: Origin ASN mismatch (Origin Hijack)
    assert rov.validate_origin("203.0.113.0/24", 9999) == RovState.INVALID

    # 4. Invalid: Prefix length exceeds MaxLength (Sub-prefix Hijack)
    assert rov.validate_origin("203.0.113.0/25", 100) == RovState.INVALID

    # 5. NotFound: No VRP covers this address space
    assert rov.validate_origin("192.0.2.0/24", 100) == RovState.NOT_FOUND