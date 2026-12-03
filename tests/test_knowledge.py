import pytest

from pqc_scanner.knowledge import (
    ALGORITHMS,
    PQ_SAFE,
    PRIVATE_KEY_IN_REPO,
    SEVERITY_ORDER,
    STATUSES,
    VULNERABLE,
    lookup,
    rsa_size_note,
)


def test_every_algorithm_has_valid_status_and_severity():
    for alg in ALGORITHMS.values():
        assert alg.status in STATUSES
        assert alg.severity in SEVERITY_ORDER
        assert alg.replacement


@pytest.mark.parametrize("name", ["RSA", "ECDSA", "ECDH", "DH", "DSA", "EdDSA", "X25519"])
def test_shor_broken_algorithms_are_vulnerable(name):
    assert lookup(name).status == VULNERABLE


@pytest.mark.parametrize("name", ["ML-KEM", "ML-DSA", "SLH-DSA", "AES-256", "SHA-384", "HYBRID-KEX"])
def test_post_quantum_algorithms_are_safe(name):
    assert lookup(name).status == PQ_SAFE
    assert lookup(name).severity == "info"


def test_replacements_point_to_nist_standards():
    assert "FIPS 203" in lookup("ECDH").replacement
    assert "FIPS 204" in lookup("ECDSA").replacement


def test_private_key_entry_is_critical():
    assert lookup("PRIVATE-KEY-FILE") is PRIVATE_KEY_IN_REPO
    assert PRIVATE_KEY_IN_REPO.severity == "critical"


def test_unknown_algorithm_raises():
    with pytest.raises(KeyError):
        lookup("ROT13")


def test_rsa_size_note():
    assert "below" in rsa_size_note(1024)
    assert "Shor" in rsa_size_note(4096)
    assert rsa_size_note(None) == ""
