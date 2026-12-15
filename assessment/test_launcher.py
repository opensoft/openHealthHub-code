"""Offline release, image and assessment controls for 006."""
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

import instance
import source


class ReleaseBoundary(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.archive = self.root / "cache" / "openemr-8.6.0.tar.gz"
        self.archive.parent.mkdir()
        self.use_archive = patch.object(source, "ARCHIVE", self.archive, create=True)
        self.use_archive.start()
        self.addCleanup(self.use_archive.stop)

    def test_other_files_are_rejected_before_hashing(self):
        self.check_redirect(self.root / self.archive.name, self.root / self.archive.name)

    def test_parent_traversal_cannot_select_another_archive(self):
        self.check_redirect(self.root / self.archive.name, self.archive.parent / ".." / self.archive.name)

    def test_directory_instead_of_archive_does_not_leak_descriptors(self):
        self.archive.mkdir()
        descriptors = Path("/proc/self/fd")
        before = set(descriptors.iterdir())
        with patch.object(source.hashlib, "file_digest") as digest:
            for _ in range(3):
                with self.assertRaisesRegex(ValueError, "^release$"):
                    source.release(self.archive)
            digest.assert_not_called()
        self.assertEqual(set(descriptors.iterdir()), before)

    def test_symlinked_cache_cannot_redirect_release(self):
        actual = self.root / "alternate"
        self.archive.parent.rename(actual)
        self.archive.parent.symlink_to(actual, target_is_directory=True)
        self.check_redirect(actual / self.archive.name, self.archive)

    def test_archive_symlink_is_not_followed(self):
        actual = self.root / self.archive.name
        self.archive.symlink_to(actual)
        self.check_redirect(actual, self.archive)

    def check_redirect(self, actual, selector):
        with actual.open("wb") as stream:
            stream.truncate(231252857)
        with patch.object(source.hashlib, "file_digest") as digest:
            with self.assertRaisesRegex(ValueError, "^release$"):
                source.release(selector)
            digest.assert_not_called()


class AssessmentControls(unittest.TestCase):
    def test_cli_rejects_mixed_modes_before_archive_access_or_launch(self):
        path = str(source.ARCHIVE)
        for args in ([path, "--preflight"], ["--preflight", path], [path, "extra"], []):
            with self.subTest(args=args), patch.object(sys, "argv", [source.__file__, *args]), \
                    patch.object(sys, "path", sys.path.copy()), \
                    patch.object(source.os, "open", side_effect=OSError) as lookup, \
                    patch.object(source.subprocess, "run") as launch:
                with self.assertRaisesRegex(SystemExit, "^assessment could not be verified$"):
                    runpy.run_path(source.__file__, run_name="__main__")
                lookup.assert_not_called()
                launch.assert_not_called()

    def test_preflight_binds_each_probe_and_cleanup_at_creation(self):
        pending = []
        with patch.object(source, "probe_image") as probe, patch.object(source, "removed") as remove:
            with patch.object(source, "guarded", side_effect=lambda *pair: pending.append(pair)):
                source.preflight()
            self.assertEqual(len(pending), 2)
            for launch, cleanup in reversed(pending):
                launch()
                cleanup()
        self.assertEqual([call.args[2] for call in probe.call_args_list], [False, True])
        names = [call.args[0] for call in probe.call_args_list]
        self.assertEqual(len(set(names)), 2)
        self.assertEqual(names, [call.args[0] for call in remove.call_args_list])

    def test_http_diagnostics_are_silent_for_both_call_forms(self):
        handler = object.__new__(instance.Front)
        output = io.StringIO()
        with redirect_stderr(output), redirect_stdout(output):
            handler.log_message("discard %s", "query")
            handler.log_message(format="discard query")
        self.assertEqual(output.getvalue(), "")

    def test_initial_interruption_validates_the_whole_receipt(self):
        status = {"installed": True, "stopped": "initial", "reason": "transport"}
        report = source.initial_failure(status)["report"]
        self.assertEqual(report["milliseconds"], {})
        self.assertEqual(set(report["results"].values()), {("unproven", "transport")})
        for extra in ({"installed": 1}, {"reason": "denied"}, {"subjects": 2}, {"link_ms": 0},
                      {"stopped": "identity"}):
            with self.subTest(extra=extra):
                invalid = {**status, **extra}
                with self.assertRaisesRegex(RuntimeError, "^unexpected-instance-output$"):
                    source.initial_failure(invalid)


class DependencyRecipe(unittest.TestCase):
    recipe = Path(__file__).with_name("Dockerfile").read_text().replace("\\\n", " ")

    def test_debian_base_has_one_immutable_reference(self):
        reference = self.recipe.splitlines()[0].split()[1]
        self.assertEqual(reference, "debian@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d")

    def test_install_list_is_sorted_and_unique(self):
        packages = self.recipe.split("--no-install-recommends", 1)[1].splitlines()[0].split("&&")[0].split()
        self.assertIn("php8.4-cli", packages)
        self.assertEqual(packages, sorted(set(packages)))

    def test_apt_lists_removed_in_install_layer(self):
        layer = next(line for line in self.recipe.splitlines() if "apt-get install" in line)
        self.assertIn("&& rm -rf /var/lib/apt/lists/*", layer)
