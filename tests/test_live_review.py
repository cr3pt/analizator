import json
from uuid import uuid4

import pytest

from analizator.audit import verify
from analizator.cli import main
from analizator.commands import Case
from analizator.live_review import FOR_EXPORT, IMPORTANT, Review, list_reviews, save_review
from analizator.scan_live import ReviewableHit
from analizator.scan_resume import Checkpoint


def test_exact_review_binding_for_repeated_paths_and_export(tmp_path):
    directory = tmp_path / "scan.noindex"
    case = Case(str(directory), "Ada", False)
    first, second, lost = (uuid4().hex for _ in range(3))
    one = ReviewableHit("m", "match", "/same", 123, {"which": 1}, review_key=first)
    two = ReviewableHit("m", "match", "/same", 123, {"which": 2}, review_key=second)
    stage = Checkpoint(case.db._db, "test")
    stage.stage(two)  # order of publication is not the order of detection
    stage.stage(one)
    stage.publish()
    case.close()

    review = Review(second, "/same", "match", "Checked", True, True, "Ada")
    missing = Review(lost, "/same", "match", "Never published", False, True, "Ada")
    save_review(directory, review)
    save_review(directory, missing)
    cmd = ["apply-live-review", "--case", str(directory), "--examiner", "Ada"]
    assert main(cmd) == 0
    assert list_reviews(directory) == [missing]
    save_review(directory, review)  # simulate crash after DB commit but before draft removal
    assert main(cmd) == 0
    case = Case(str(directory), "Ada", False)
    rows = case.db.artifacts()
    target = str(next(row["id"] for row in rows if row["data"]["which"] == 2))
    other = str(next(row["id"] for row in rows if row["data"]["which"] == 1))
    assert case.db.tags_for("artifact", other) == []
    assert set(case.db.tags_for("artifact", target)) == {IMPORTANT, FOR_EXPORT}
    assert [r["body"] for r in case.db.notes_for("artifact", target)] == ["Checked"]
    assert case.db.notes_for("artifact", other) == []
    case.close()

    out = directory / "marked.json"
    assert main(["export-marked", "--case", str(directory), "--out", str(out)]) == 0
    payload = json.loads(out.read_text())
    assert [r["data"]["which"] for r in payload["artifacts"]] == [2]
    assert "review_key" not in payload["artifacts"][0]
    assert "Never published" not in out.read_text()
    assert verify(str(directory / "audit.jsonl")).ok


def test_review_drafts_do_not_follow_output_symlinks(tmp_path):
    from analizator.live_review import NAME

    outside = tmp_path / "target"
    outside.write_bytes(b"untouched")
    directory = tmp_path / "case"
    directory.mkdir()
    try:
        (directory / NAME).symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError):
        save_review(directory, Review(uuid4().hex, "/sample", "match", "note", False, True, "Ada"))
    assert outside.read_bytes() == b"untouched"
