import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from analizator.gui import vm_scan
from analizator.gui.i18n import tr
from analizator.gui.jobs import SECRET_VAR, Target, Unlock


@pytest.mark.parametrize(("code", "output", "expected"), [
    (0, '{"matched":true}', "The Custom rule matched the selected file."),
    (0, '{"matched":false}', "The Custom rule did not match the selected file."),
    (0, '{"matched":0}', "Rejected an invalid Custom VM response."),
    (0, '{"matched":true,"matched":false}', "Rejected an invalid Custom VM response."),
    (0, '{"matched":true,"raw":"private"}', "Rejected an invalid Custom VM response."),
    (vm_scan.runner.CANCELLED, "private", None),
    (1, "private", "The Custom rule could not run. Check the rule and rebuild the isolated VM "
                   "with the installer after updating Analizator. No analysis ran on the host."),
])
def test_custom_vm_strict_output_and_exact_scope(monkeypatch, code, output, expected):
    target = Target("/local/evidence.E01", 4, 3, Unlock("recovery", "PRIVATE", "test"), shadow=1)
    jobs = []
    messages = []
    monkeypatch.setattr(vm_scan, "_ready", lambda _: True)
    monkeypatch.setattr(vm_scan.QFileDialog, "getOpenFileName", lambda *_: ("/local/rule.json", ""))
    monkeypatch.setattr(vm_scan, "_run_job", lambda _, job: (jobs.append(job) or code, output))
    monkeypatch.setattr(vm_scan, "message", lambda _, text, **kw: messages.append((text, kw)))
    vm_scan.inspect_custom(None, target, "/from-image.bin", current=lambda: True)
    assert len(jobs) == 1
    assert jobs[0].args == (
        "vm-scan-image", "/local/evidence.E01", "--partition", "4", "--volume", "3", "--shadow", "1",
        "--recovery-key-env", SECRET_VAR, "--legal-basis", "test",
        "--path", "/from-image.bin", "--custom-plugin", "/local/rule.json",
    )
    assert jobs[0].env == {SECRET_VAR: "PRIVATE"}
    expected_args = {"warning": False} if expected and expected.startswith("The Custom rule ") and code == 0 else {}
    assert messages == ([(tr(expected), expected_args)] if expected else [])


@pytest.mark.parametrize(("ready", "rule", "after_picker"), [
    (False, "/local/rule.json", True), (True, "", True), (True, "/local/rule.json", False),
])
def test_custom_vm_refuses_unavailable_cancelled_or_stale_scope(monkeypatch, ready, rule, after_picker):
    monkeypatch.setattr(vm_scan, "_ready", lambda _: ready)
    monkeypatch.setattr(vm_scan.QFileDialog, "getOpenFileName", lambda *_: (rule, ""))
    monkeypatch.setattr(vm_scan, "_run_job", lambda *_: pytest.fail("unexpected job"))
    states = iter((True, after_picker))
    vm_scan.inspect_custom(None, Target("/local/evidence.E01", 4), "/sample",
                           current=lambda: next(states))
