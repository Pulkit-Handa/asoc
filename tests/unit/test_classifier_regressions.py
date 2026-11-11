from agents.triage.models import SecBERTClassifier


def test_benign_annotation_cannot_override_impact_signal():
    result = SecBERTClassifier._heuristic_classify("File encryption alert with analyst text marked benign")
    assert result.category == "Impact"
