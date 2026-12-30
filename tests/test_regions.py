"""Core checks using real dtc conversions and disposable, synthetic data."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_host import EXPECTED, ROOT

sys.path.insert(0, str(ROOT))
import dtb_regions


class RegionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='tree inputs ')
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'board fixture.dtb'

    def compile_fixture(self):
        subprocess.run([os.environ.get('DTC') or 'dtc', '-I', 'dts', '-O', 'dtb',
                        '-o', self.path, ROOT / 'tests/regions.dts'], check=True)

    def test_translated_regions(self):
        self.compile_fixture()
        self.assertEqual(dtb_regions.read_regions(self.path), EXPECTED)

    def test_model_uses_decompiled_text(self):
        self.compile_fixture()
        convert = dtb_regions._convert

        def rename_in_dts(source, target, data):
            result = convert(source, target, data)
            if target == 'dts':
                return result.replace(b'timer@10', b'clock@10')
            return result

        with patch.object(dtb_regions, '_convert', rename_in_dts):
            self.assertEqual([r.name for r in dtb_regions.read_regions(self.path)],
                             ['clock', 'clock_1', 'uart'])

    def test_invalid_input(self):
        self.path.write_bytes(b'Not a flattened device tree')
        with self.assertRaisesRegex(ValueError, 'dtb -> dts failed'):
            dtb_regions.read_regions(self.path)

    def test_missing_compiler(self):
        self.path.touch()
        with patch.dict(os.environ, DTC=str(self.path.parent / 'absent compiler')):
            with self.assertRaisesRegex(RuntimeError, 'Cannot run device tree compiler'):
                dtb_regions.read_regions(self.path)
