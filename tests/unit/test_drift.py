import pytest

from ml.drift_detection.monitor import compute_psi


def test_identical_distributions_have_zero_psi():
    scores = [0.0, 0.2, 0.55, 0.9, 1.0]
    assert compute_psi(scores, scores) == 0.0


def test_psi_detects_separated_confidence_values():
    assert compute_psi([0.21] * 100, [0.81] * 100) > 0.20


@pytest.mark.parametrize("values", [[], [float("nan")], [1.1], [-0.1]])
def test_psi_rejects_invalid_scores(values):
    with pytest.raises(ValueError):
        compute_psi(values, [0.2])
