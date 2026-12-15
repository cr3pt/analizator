# FILE: tests/test_gui_bitlocker.py
"""GUI unlock of BitLocker volumes (T-058f): .BEK file, Identifier from the locked message, Session."""
import gzip
import os
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
pytest.importorskip("cryptography")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from analizator.cli import build_parser
from analizator.gui import jobs
from analizator.gui.unlock_fields import protectors
from tests.bitlocker_build import build

DATA = Path(__file__).parent / "data"
RK = "235818-357951-253979-013365-241120-245575-342914-591910"


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


@pytest.fixture(scope="module")
def vol():
    return build(gzip.decompress((DATA / "ntfs.raw.gz").read_bytes()), {"password": "pw-1", "recovery": RK, "bek": ""})


def _locked(vol) -> str:
    return ("task failed: BitLockerError: BitLocker volume is locked: unlock with ... Protectors: "
            f"password Identifier {{{vol.ids['password']}}}; recovery password Identifier {{{vol.ids['recovery']}}}; "
            f"startup key Identifier {{{vol.ids['bek'].upper()}}}")


def test_unlock_job_arguments(tmp_path: Path, vol) -> None:
    bek = tmp_path / "k.BEK"
    bek.write_bytes(vol.bek)
    u = jobs.Unlock("bek", str(bek), "nakaz", key_id="{" + vol.ids["bek"].upper() + "}")
    assert u.key_id == vol.ids["bek"] and u.env() == {} and u.pair() == ("bek", vol.bek.hex())
    a = build_parser().parse_args(["ls", *jobs.Target("x.raw", unlock=u).args()])
    assert (a.bek_file, a.key_id, a.legal_basis) == (str(bek), vol.ids["bek"], "nakaz")
    r = jobs.Unlock("recovery", RK, "zgoda", key_id=vol.ids["recovery"])
    assert r.env() == {jobs.SECRET_VAR: RK} and RK not in " ".join(r.args())
    with pytest.raises(ValueError, match="GUID"):
        jobs.Unlock("recovery", RK, "zgoda", key_id="1234")


def test_protectors_from_locked_message(vol) -> None:
    assert protectors(_locked(vol)) == [("password", vol.ids["password"]), ("recovery password", vol.ids["recovery"]),
                                        ("startup key", vol.ids["bek"])]


def test_dialog_offers_identifiers(qapp, vol) -> None:
    from analizator.gui import dialogs

    assert dialogs.is_locked_error(_locked(vol))
    dlg = dialogs.UnlockDialog(None, "bl.raw", _locked(vol))
    f = dlg.fields
    assert f.kind.currentData() == "recovery" and f.chosen_id() == vol.ids["recovery"]
    f.key_id.setCurrentIndex(f.key_id.findData(vol.ids["bek"]))
    assert f.kind.currentData() == "bek" and f.browse.isVisibleTo(dlg)
    f.key_id.setCurrentIndex(0)
    assert f.chosen_id() is None
    f.key_id.setEditText("nie-guid")
    with pytest.raises(ValueError):
        f.unlock()


def test_session_opens_unlocked_ntfs(qapp, tmp_path: Path, vol) -> None:
    from analizator.gui.dialogs import is_locked_error
    from analizator.gui.model import Session

    img = tmp_path / "bl.raw"
    img.write_bytes(vol.image)
    s = Session(str(img))
    with pytest.raises(Exception) as exc:
        s.open_partition(None)
    assert is_locked_error(str(exc.value)) and vol.ids["recovery"] in str(exc.value)
    s.unlock, s.key_id = ("recovery", RK), vol.ids["recovery"]
    assert "ntfs" in s.open_partition(None).lower()
    s.img.close()
