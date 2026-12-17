"""The private controller must stop on partial cleanup or changed native evidence."""
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import MagicMock, patch

import broker
import stations


class Controller(unittest.TestCase):
    def test_fault_cannot_replace_existing_evidence(self):
        for cause in ("receipt", "authority", "service", "storage"):
            with self.subTest(cause=cause):
                current = {"evidence": "before", "cases": "same", "claims": "same"}
                host = broker.Broker.__new__(broker.Broker)
                host.cause = cause
                host.path = SimpleNamespace(preserved=lambda: ({}, current.copy()))
                host.disturb = lambda: current.update(evidence="changed")
                with patch.object(stations, "watch", return_value=({}, {})) as observed:
                    with self.assertRaises(ValueError):
                        host.watch()
                    observed.assert_not_called()

    def test_broken_station_still_requires_scoped_cleanup(self):
        launcher = MagicMock()
        launcher.gate.return_value = ""
        sandbox = MagicMock()
        sandbox.profile.return_value = ["--tmpfs", "/run/openhealthhub:rw,exec,nosuid,nodev,"
              "uid=65534,gid=65534,mode=0700,size=448m"]
        process = MagicMock()
        process.stdin.close.side_effect = BrokenPipeError
        client = MagicMock()
        client.__enter__.return_value = process
        modules = {"sandbox": sandbox, "drill": SimpleNamespace(sites=SimpleNamespace(launcher=launcher))}
        with patch.dict(sys.modules, modules), patch("stations.subprocess.Popen", return_value=client) as start, \
             patch.object(stations.Wire, "read", side_effect=ValueError):
            def attempt():
                with stations.station("receiver"):
                    self.fail("unexpected startup")
            with self.assertRaises((OSError, ValueError, RuntimeError)):
                attempt()
        args = start.call_args.args[0]
        name = args[args.index("--name")+1]
        self.assertIn("ohh.007="+name, args)
        launcher.cleanup.assert_called_once_with([(name, process)])
