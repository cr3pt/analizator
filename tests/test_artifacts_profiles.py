# FILE: tests/test_artifacts_profiles.py
import plistlib
import random

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_profiles import (
    ProfileError,
    classify,
    load_plist,
    payloads,
    scan_profiles,
)

MDM = {"PayloadType": "com.apple.mdm", "PayloadIdentifier": "com.evil.mdm",
       "ServerURL": "https://mdm.evil.example/server", "Topic": "com.apple.mgmt.x"}
ROOT = {"PayloadType": "com.apple.security.root", "PayloadIdentifier": "com.evil.ca", "PayloadContent": b"\x30"}
WIFI = {"PayloadType": "com.apple.wifi.managed", "SSID_STR": "corp"}
PPPC = {"PayloadType": "com.apple.TCC.configuration-profile-policy",
        "Services": {"SystemPolicyAllFiles": [{"Identifier": "com.evil"}], "Accessibility": []}}


def profile(*items, ident="com.evil.profile"):
    return {"PayloadType": "Configuration", "PayloadIdentifier": ident, "PayloadContent": list(items)}


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset : offset + size]


def run(files):
    entries = [FileEntry(p, i, "file", len(b), mtime_ns=9) for i, (p, b) in enumerate(files.items())]
    errors = []
    return {a.source_path: a for a in scan_profiles(FakeFs(files), entries, errors)}, errors


@pytest.mark.parametrize("path,kind", [
    ("/Users/a/Downloads/x.mobileconfig", "profile"), ("/tmp/X.CONFIGPROFILE", "profile"),
    ("/private/var/db/ConfigurationProfiles/Store/ConfigProfiles.binary", "store"),
    ("/var/db/ConfigurationProfiles/Store/.hidden", None),
    ("/private/var/db/ConfigurationProfiles/Settings/.cloudConfigHasActivationRecord", "dep"),
    ("/Library/Managed Preferences/com.apple.Safari.plist", "managed"),
    ("/Library/Managed Preferences/anna/com.google.Chrome.plist", "managed"),
    ("/Library/Preferences/com.apple.Safari.plist", None),
])
def test_classify(path, kind):
    assert classify(path) == kind


def test_mobileconfig_payloads_and_severity():
    raw = plistlib.dumps(profile(MDM, ROOT, WIFI, PPPC))
    arts, errors = run({"/Users/a/Downloads/p.mobileconfig": raw})
    a = arts["/Users/a/Downloads/p.mobileconfig"]
    assert a.kind == "config_profile" and a.data["severity"] == "medium" and a.attack == ("T1553.004",)
    types = [p["type"] for p in a.data["payloads"]]
    assert types == ["Configuration", "com.apple.mdm", "com.apple.security.root", "com.apple.wifi.managed",
                     "com.apple.TCC.configuration-profile-policy"]
    assert a.data["payloads"][1]["details"]["ServerURL"] == "https://mdm.evil.example/server"
    assert a.data["payloads"][4]["details"]["services"] == ["Accessibility", "SystemPolicyAllFiles"]
    assert a.data["identifier"] == "com.evil.profile" and a.data["cms_signed"] is False and errors == []


def test_signed_profile_and_binary_store():
    xml = plistlib.dumps(profile(WIFI))
    signed = b"\x30\x82\x10\x00\x06\x09*\x86H\x86\xf7\r\x01\x07\x02" + xml + b"\xa0\x82junk"
    store = plistlib.dumps({"_computerlevel": [{"ProfileItems": [MDM]}], "anna": [profile(WIFI)]},
                           fmt=plistlib.FMT_BINARY)
    arts, _ = run({"/x.mobileconfig": signed,
                   "/private/var/db/ConfigurationProfiles/Store/ConfigProfiles.binary": store})
    assert arts["/x.mobileconfig"].data["cms_signed"] and arts["/x.mobileconfig"].data["severity"] == "info"
    st = arts["/private/var/db/ConfigurationProfiles/Store/ConfigProfiles.binary"].data
    assert st["source"] == "store" and st["severity"] == "medium"
    assert sorted(p["type"] for p in st["payloads"]) == ["Configuration", "com.apple.mdm", "com.apple.wifi.managed"]


def test_managed_preferences_dep_marker_and_errors():
    files = {"/Library/Managed Preferences/anna/com.google.Chrome.plist":
             plistlib.dumps({"ExtensionInstallForcelist": ["abc;https://x"], "HomepageLocation": "x"}),
             "/private/var/db/ConfigurationProfiles/Settings/.cloudConfigProfileInstalled": b"",
             "/bad.mobileconfig": b"<?xml garbage", "/nocms.mobileconfig": b"\x30\x82 no plist inside"}
    arts, _ = run(files)
    m = arts["/Library/Managed Preferences/anna/com.google.Chrome.plist"].data
    assert (m["user"], m["domain"], m["keys"]) == ("anna", "com.google.Chrome",
                                                   ["ExtensionInstallForcelist", "HomepageLocation"])
    dep = arts["/private/var/db/ConfigurationProfiles/Settings/.cloudConfigProfileInstalled"]
    assert dep.kind == "mdm_enrollment_marker" and dep.data["marker"] == ".cloudConfigProfileInstalled"
    assert arts["/bad.mobileconfig"].kind == "profile_unparseable"
    assert "without an embedded XML plist" in arts["/nocms.mobileconfig"].data["error"]


def test_nesting_bomb_is_bounded():
    node: object = MDM
    for _ in range(100):
        node = [node]
    with pytest.raises(ProfileError, match="deeply nested"):
        payloads(node)
    with pytest.raises(ProfileError, match="too large"):
        payloads([[1] * 30000])


def test_mutation_fuzz():
    rng = random.Random(7)
    base = plistlib.dumps(profile(MDM, ROOT, PPPC), fmt=plistlib.FMT_BINARY)
    for _ in range(3000):
        data = bytearray(base)
        for _ in range(rng.randint(1, 10)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            payloads(load_plist(bytes(data))[0])
        except ProfileError:
            pass
        run({"/f.mobileconfig": bytes(data)})
