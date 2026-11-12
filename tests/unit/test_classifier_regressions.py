from agents.triage.models import SecBERTClassifier


def test_benign_annotation_cannot_override_impact_signal():
    result = SecBERTClassifier._heuristic_classify("File encryption alert with analyst text marked benign")
    assert result.category == "Impact"


def test_unknown_log_has_low_confidence():
    result = SecBERTClassifier._heuristic_classify("periodic service status")
    assert result.category == "Benign"
    assert result.confidence < 0.70
