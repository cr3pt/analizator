"""T-008 validation on a REAL E01 (opt-in).

Set ANALIZATOR_TEST_E01=<first segment> and ANALIZATOR_TEST_E01_SHA256=<sha256 of the media data>
(e.g. from `ewfexport -f raw` + sha256sum, or the provider's published hash). Needs libewf-python.
"""
import importlib.util
import os

import pytest

from analizator.hashing import hash_image
from analizator.imageio import EwfImage, open_image

pytestmark = pytest.mark.integration
PATH = os.environ.get("ANALIZATOR_TEST_E01")
SHA256 = os.environ.get("ANALIZATOR_TEST_E01_SHA256", "").lower()
needs_real = pytest.mark.skipif(
    not (PATH and SHA256 and importlib.util.find_spec("pyewf")),
    reason="set ANALIZATOR_TEST_E01 + ANALIZATOR_TEST_E01_SHA256 and install libewf-python",
)


@needs_real
def test_real_e01_hash_matches_and_stored_hash_agrees():
    with open_image(PATH) as img:
        assert isinstance(img, EwfImage)
        d = hash_image(img)
        stored = img.stored_hashes()
    assert d.sha256 == SHA256
    for algo, value in stored.items():
        assert getattr(d, algo) == value
