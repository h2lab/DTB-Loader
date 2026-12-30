"""Physical, byte-addressed regions in a flattened device tree."""
import io
import os
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent / 'pyfdt'))
from pyfdt.pyfdt import FdtBlobParse, FdtNode, FdtProperty, FdtPropertyStrings, FdtPropertyWords


class Region(NamedTuple):
    name: str
    address: int
    size: int


def prop(node, key):
    try:
        return node[node.index(key)]
    except ValueError:
        return None


def cells(p):
    if type(p) is FdtProperty:
        return []
    if isinstance(p, FdtPropertyWords):
        return p.words
    # pyfdt infers types from content; a cell can look like an ASCII string.
    if isinstance(p, FdtPropertyStrings):
        raw = p.to_raw().encode('ascii')
        if len(raw) % 4 == 0:
            return [x for x, in struct.iter_unpack('>I', raw)]
    raise ValueError('invalid cells in ' + p.name)


def width(node, key, default):
    p = prop(node, key)
    if p is None:
        return default
    n, = cells(p)
    return n


def tuples(p, widths):
    data = cells(p)
    stride = sum(widths)
    if not stride or len(data) % stride:
        raise ValueError('invalid tuple width in ' + p.name)
    for i in range(0, len(data), stride):
        row = []
        for w in widths:
            n = 0
            for cell in data[i:i+w]:
                n = (n << 32) | cell
            i += w
            row.append(n)
        yield row


def _convert(source, target, data):
    executable = os.environ.get('DTC') or 'dtc'
    try:
        proc = subprocess.run([executable, '-I', source, '-O', target, '-o', '-', '-'],
                              input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as exc:
        raise RuntimeError('Cannot run device tree compiler %r: %s' % (executable, exc)) from exc
    if proc.returncode:
        raise ValueError('dtc %s -> %s failed: %s' %
                         (source, target, proc.stderr.decode(errors='replace').strip()))
    return proc.stdout


def read_regions(path):
    """Decompile first; pyfdt decodes only the recompiled, in-memory DTS."""
    dts = _convert('dtb', 'dts', Path(path).read_bytes())
    blob = _convert('dts', 'dtb', dts)
    root = FdtBlobParse(io.BytesIO(blob)).to_fdt().get_rootnode()
    return _regions(root)


def _regions(root):
    regions = []
    names = set()

    def visit(bus, windows):
        a = width(bus, '#address-cells', 2)
        s = width(bus, '#size-cells', 1)
        if not a or not s:
            return  # identifiers without a byte extent (e.g. CPU IDs)
        for node in bus:
            if not isinstance(node, FdtNode):
                continue
            status = prop(node, 'status')
            if status is not None and status[0] not in ('ok', 'okay'):
                continue
            reg = prop(node, 'reg')
            if reg is not None:
                for i, (addr, size) in enumerate(tuples(reg, (a, s))):
                    if not size:
                        continue
                    for table in windows:
                        matches = [base + addr - start for start, base, span in table
                                   if start <= addr and addr + size <= start + span]
                        if not matches:
                            break
                        if len(matches) != 1:
                            raise ValueError('ambiguous ranges for ' + node.name)
                        addr = matches[0]
                    else:
                        stem = re.sub('[^A-Za-z0-9_]', '_', node.name.split('@')[0])
                        name = stem if not i else '%s_%d' % (stem, i)
                        if name in names:
                            name += '_%x' % addr
                        if name in names:
                            raise ValueError('duplicate region name: ' + name)
                        names.add(name)
                        regions.append(Region(name, addr, size))
            ranges = prop(node, 'ranges')
            if ranges is None:
                continue  # absent ranges does not mean identity
            child_a = width(node, '#address-cells', 2)
            if child_a > 2:
                continue  # binding-specific addresses (e.g. PCI space flags)
            table = list(tuples(ranges, (child_a, a, width(node, '#size-cells', 1))))
            visit(node, ([table] + windows) if table else windows)

    visit(root, [])
    ordered = sorted(regions, key=lambda r: r.address)
    for prev, cur in zip(ordered, ordered[1:]):
        if prev.address + prev.size > cur.address:
            raise ValueError('overlapping DTB regions: %s and %s' % (prev.name, cur.name))
    return ordered
