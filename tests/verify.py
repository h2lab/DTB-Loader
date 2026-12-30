"""Compile a synthetic fixture and verify a single host, without auto-analysis."""
import argparse
import os
import subprocess
import tempfile
from pathlib import Path

from check_host import check_ghidra, ROOT

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('host', choices=('ida', 'ghidra', 'binja'))
args = parser.parse_args()
with tempfile.TemporaryDirectory() as temp:
    work = Path(temp)
    dtb = work / 'fixture with spaces.dtb'
    subprocess.run([os.environ.get('DTC') or 'dtc', '-I', 'dts', '-O', 'dtb', '-o', dtb,
                    ROOT / 'tests/regions.dts'], check=True)
    if args.host in ('ida', 'binja'):
        binary = work / 'fixture.o'
        subprocess.run(['cc', '-m64', '-x', 'c', '-c', '-o', binary, '-'],
                       input=b'int synthetic_data = 1;\n', check=True)
    if args.host == 'ida':
        idat = os.environ.get('IDAT', '/Applications/IDA Professional 9.0.app/Contents/MacOS/idat64')
        marker = work / 'passed'
        log = work / 'ida.log'
        proc = subprocess.run([idat, '-A', '-a', '-L' + str(log), '-S"%s"' % (ROOT / 'tests/check_host.py'), str(binary)],
                              cwd=work, env=dict(os.environ, DTB_TEST_PATH=str(dtb), DTB_TEST_MARKER=str(marker)))
        if proc.returncode or not marker.exists():
            raise SystemExit(log.read_text(errors='replace') if log.exists() else 'IDA did not run the fixture')
    elif args.host == 'binja':
        bundle = Path('/Applications/Binary Ninja.app/Contents')
        launcher = os.environ.get('BINJA_PYTHON') or bundle / 'MacOS/bnpython3'
        api = os.environ.get('BINJA_API') or str(bundle / 'Resources/python')
        marker = work / 'passed'
        env = dict(os.environ, DTB_TEST_HOST='binja', DTB_TEST_BINARY=str(binary),
                   DTB_TEST_PATH=str(dtb), DTB_TEST_MARKER=str(marker))
        env['PYTHONPATH'] = os.pathsep.join(filter(None, (api, str(ROOT), env.get('PYTHONPATH'))))
        subprocess.run([launcher, ROOT / 'tests/check_host.py'], cwd=work, env=env, check=True)
        if not marker.exists():
            raise SystemExit('Binary Ninja did not complete the fixture')
    else:
        import pyghidra
        pyghidra.start()
        binary = work / 'fixture.bin'
        binary.write_bytes(b'\x00')
        with pyghidra.open_program(binary, language='AARCH64:LE:64:v8A', analyze=False) as api:
            check_ghidra(dtb, api.getCurrentProgram())
    print(args.host + ': DTB region checks passed')
