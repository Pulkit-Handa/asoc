import pytest

from ml.drift_detection.monitor import compute_psi


def test_identical_distributions_have_zero_psi():
    scores = [0.0, 0.2, 0.55, 0.9, 1.0]
    assert compute_psi(scores, scores) == 0.0
