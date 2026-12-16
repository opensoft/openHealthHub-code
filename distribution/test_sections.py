"""Verify actual ELF section names. A literal in the unwinder is not a section."""
from pathlib import Path
import unittest

import compile_check


class SectionTable(unittest.TestCase):
    def test_elf_section_and_inert_literal(self):
        self.assertTrue(hasattr(compile_check, "stripped"), "missing section table check")
        binary = Path("/usr/bin/true").read_bytes()
        self.assertIn(b".gnu.version\0", binary[-4096:])
        self.assertTrue(compile_check.stripped(binary+b".debug_info\0"))
        altered = binary.replace(b".gnu.version\0", b".debug_info\0\0")
        self.assertFalse(compile_check.stripped(altered))
