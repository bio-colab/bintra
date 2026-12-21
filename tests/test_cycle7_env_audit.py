"""Cycle 7 batch B guard: Linux virtual-interface classification.

Ground truth (2026-12-19 VM): /sys/class/net/host0 resolves to
/sys/devices/virtual/net/host0 and has no device symlink, yet the
name-prefix heuristic reported is_virtual=False. sysfs realpath is
the authority; the name list is only a fallback.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux sysfs only")
class TestVirtualInterfaceGroundTruth(unittest.TestCase):
    def _adapters(self, include_virtual=True):
        from windows_intelligence.system_introspection.network_inspector import (
            NetworkHardwareInspector)
        return NetworkHardwareInspector._audit_network_adapters_linux(
            include_virtual=include_virtual)["adapters"]

    def test_sysfs_virtual_interfaces_are_virtual(self):
        for a in self._adapters():
            real = os.path.realpath(os.path.join("/sys/class/net",
                                                  a["friendly_name"]))
            if "/devices/virtual/" in real:
                self.assertTrue(a["is_virtual"], a["friendly_name"])

    def test_include_virtual_false_excludes_sysfs_virtual(self):
        for a in self._adapters(include_virtual=False):
            real = os.path.realpath(os.path.join("/sys/class/net",
                                                  a["friendly_name"]))
            self.assertNotIn("/devices/virtual/", real)


if __name__ == "__main__":
    unittest.main()
