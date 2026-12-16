# Copyright (c) 2026 KeelLinux maintainers
"""What every test of this directory shares

The unprivileged listeners and the VIP's controller take their root
helper's connection from root alone, and set no new privileges and not
dumpable on their process (keel#455). A test runs both sides in its own
process as one user, which is not root: there the helper is the test's
own uid, and the test's process is left as it is.
tests/test_mesh_listener_trust.py tests both rules as a machine has
them.
"""

import os

import pytest

from keel.mesh import bridge


@pytest.fixture(autouse=True)
def _one_user_runs_both_sides(request, monkeypatch):
    if request.node.get_closest_marker("machine_rules") is None:
        monkeypatch.setattr(bridge, "HELPER_UID", os.getuid())
        monkeypatch.setattr(bridge, "confine", lambda prctl=None: True)
    yield


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "machine_rules: keep keel.mesh.bridge's HELPER_UID and"
        " confine as a machine has them")
