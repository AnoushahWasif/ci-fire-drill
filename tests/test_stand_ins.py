from pathlib import Path

CLEAN = Path(__file__).parents[1] / "stand-ins/changed-files"


def test_clean_stand_in_makes_no_requests():
    script = (CLEAN / "run.sh").read_text(encoding="utf-8")
    assert "version=clean" in script
    assert "curl" not in script and "SECRET" not in script.upper()
