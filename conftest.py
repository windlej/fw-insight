"""Root pytest config.

Point storage at a throwaway database *before* any test imports api.storage
(it reads STORAGE_PATH at import time). Without this, the test suite wrote
fixture sessions into the developer's real data/fw-insight.db.
"""

import os
import shutil
import tempfile

_TEST_DATA_DIR = tempfile.mkdtemp(prefix="fw-insight-tests-")
os.environ["STORAGE_PATH"] = os.path.join(_TEST_DATA_DIR, "test.db")


def pytest_unconfigure(config):
    shutil.rmtree(_TEST_DATA_DIR, ignore_errors=True)
