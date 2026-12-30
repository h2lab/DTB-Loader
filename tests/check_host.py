"""Run by verify.py in an actual host session."""
import os
import runpy
import traceback
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = [('timer', 0x100000210, 7), ('timer_1', 0x100000240, 0x23), ('uart', 0x100004000, 0x11)]


def rejected_import(load, path):
    invalid = Path(path).with_name('invalid tree.dtb')
    invalid.write_bytes(b'Not a flattened device tree')
    try:
        load(invalid)
    except ValueError as exc:
        assert 'dtb -> dts' in str(exc)
    else:
        raise AssertionError('invalid DTB was accepted')


def check_ida(path):
    import ida_segment as seg
    import ida_name
    load = runpy.run_path(str(ROOT / 'DTB-Loader-IDA.py'))['import_dtb']
    before = seg.get_segm_qty()
    rejected_import(load, path)
    assert seg.get_segm_qty() == before
    original = ida_name.set_name

    def reject_second(addr, name, flags):
        return False if name == 'timer_1' else original(addr, name, flags)

    with patch.object(ida_name, 'set_name', reject_second):
        try:
            load(path)
        except RuntimeError as exc:
            assert 'cannot name DTB_timer_1' in str(exc)
        else:
            raise AssertionError('failed IDA label creation did not abort')
    assert seg.get_segm_qty() == before
    for name, addr, size in EXPECTED:
        assert not seg.getseg(addr) and not ida_name.get_name(addr)
    assert load(path) == 3 and load(path) == 0
    assert seg.get_segm_qty() == before + 3
    for name, addr, size in EXPECTED:
        region = seg.getseg(addr)
        assert (seg.get_segm_name(region), region.start_ea, region.end_ea, ida_name.get_name(addr)) == (
            'DTB_' + name, addr, addr + size, name)


def check_ghidra(path, program):
    load = runpy.run_path(str(ROOT / 'DTB-Loader-Ghidra.py'))['import_dtb']
    memory = program.getMemory()
    before = len(memory.getBlocks())
    rejected_import(lambda p: load(program, p), path)
    assert len(memory.getBlocks()) == before
    assert load(program, path) == 3 and load(program, path) == 0
    assert len(memory.getBlocks()) == before + 3
    for name, addr, size in EXPECTED:
        block = memory.getBlock(name)
        start = block.getStart()
        assert (start.getOffset(), block.getSize()) == (addr, size)
        assert program.getSymbolTable().getGlobalSymbol(name, start)


def check_binja(path, binary):
    import binaryninja as bn
    from dtb_binja_plugin import import_dtb

    def snapshot(view):
        segments = sorted((s.start, s.end, s.data_offset, s.data_length, s.readable,
                           s.writable, s.executable) for s in view.segments)
        sections = sorted((s.name, s.start, s.end, s.semantics) for s in view.sections.values())
        symbols = sorted((s.raw_name, s.address, s.type) for s in view.get_symbols())
        return segments, sections, symbols

    with bn.load(binary, update_analysis=False) as view:
        assert view.address_size == 8
        load = lambda p: import_dtb(view, p)
        before = snapshot(view)
        rejected_import(load, path)
        assert snapshot(view) == before

        # A backed segment inside the last range must reject the entire import,
        # including the two otherwise creatable regions earlier in the DTB.
        _, last, _ = EXPECTED[-1]
        view.add_user_segment(last + 1, 1, 0, 1, bn.SegmentFlag.SegmentReadable)
        conflict = snapshot(view)
        previous_byte = view.read(last + 1, 1)
        assert len(previous_byte) == 1 and view.get_segment_at(last + 1).data_length == 1
        try:
            load(path)
        except (ValueError, RuntimeError):
            pass
        else:
            raise AssertionError('overlap with existing Binary Ninja memory was accepted')
        assert snapshot(view) == conflict and view.read(last + 1, 1) == previous_byte
        view.remove_user_segment(last + 1, 1)
        assert snapshot(view) == before

        assert load(path) == len(EXPECTED)
        after = snapshot(view)
        for name, addr, size in EXPECTED:
            segment = view.get_segment_at(addr)
            assert (segment.start, segment.end, segment.data_length) == (addr, addr + size, 0)
            assert segment.readable and segment.writable and not segment.executable
            section = view.sections['DTB_' + name]
            assert (section.start, section.end) == (addr, addr + size)
            assert (name, addr, bn.SymbolType.DataSymbol) in after[2]
        # Exact additions also exclude disabled, out-of-range and untranslated nodes.
        for old, new in zip(before, after):
            assert len(new) == len(old) + len(EXPECTED)
            assert all(item in new for item in old)
        assert load(path) == 0 and snapshot(view) == after


if __name__ == '__main__' and os.environ.get('DTB_TEST_HOST') == 'binja':
    check_binja(os.environ['DTB_TEST_PATH'], os.environ['DTB_TEST_BINARY'])
    Path(os.environ['DTB_TEST_MARKER']).touch()
elif __name__ == '__main__':
    import ida_pro
    try:
        check_ida(os.environ['DTB_TEST_PATH'])
        Path(os.environ['DTB_TEST_MARKER']).touch()
    except Exception:
        traceback.print_exc()
        ida_pro.qexit(1)
    ida_pro.qexit(0)
