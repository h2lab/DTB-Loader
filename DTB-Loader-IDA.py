"""Import DTB regions. Original IDA loader (c) Mathieu Renard; GPLv3."""
import sys
from pathlib import Path

import ida_ida
import ida_idaapi
import ida_kernwin
import ida_name
import ida_segment

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dtb_regions import read_regions


def import_dtb(path):
    regions = read_regions(path)
    pending = []
    bits = 64 if ida_ida.inf_is_64bit() else 32 if ida_ida.inf_is_32bit_exactly() else 16
    for name, addr, size in regions:
        end = addr + size
        if end > 1 << bits or end > ida_idaapi.BADADDR:
            raise ValueError('%s outside %d-bit database' % (name, bits))
        segname = 'DTB_' + name
        seg = ida_segment.getseg(addr)
        if (seg and seg.start_ea == addr and seg.end_ea == end and
                ida_segment.get_segm_name(seg) == segname and ida_name.get_name(addr) == name):
            continue
        following = ida_segment.get_next_seg(addr)
        if (seg or ida_name.get_name(addr) or (following and following.start_ea < end) or
                ida_segment.get_segm_by_name(segname) or
                ida_name.get_name_ea(ida_idaapi.BADADDR, name) != ida_idaapi.BADADDR):
            raise ValueError('existing segment or symbol conflicts with ' + name)
        pending.append((segname, name, addr, end))
    added = []
    try:
        for segname, name, addr, end in pending:
            seg = ida_segment.segment_t()
            seg.start_ea, seg.end_ea = addr, end
            seg.bitness = {16: 0, 32: 1, 64: 2}[bits]
            seg.perm = ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE
            seg.sel = ida_segment.setup_selector(0)
            if not ida_segment.add_segm_ex(seg, segname, 'DATA', ida_segment.ADDSEG_NOSREG | ida_segment.ADDSEG_SPARSE):
                raise RuntimeError('cannot add segment ' + segname)
            added.append(addr)
            if not ida_name.set_name(addr, name, ida_name.SN_CHECK | ida_name.SN_NOWARN):
                raise RuntimeError('cannot name ' + segname)
    except BaseException:
        failed = [addr for addr in reversed(added)
                  if not ida_segment.del_segm(addr, ida_segment.SEGMOD_KILL)]
        if failed:
            raise RuntimeError('could not roll back DTB segments at ' + ', '.join(map(hex, failed)))
        raise
    return len(pending)


def main():
    path = ida_kernwin.ask_file(False, '*.dtb', 'Import device tree regions')
    if path:
        try:
            print('DTB: created %d regions' % import_dtb(path))
        except (OSError, ValueError, RuntimeError) as exc:
            ida_kernwin.warning(str(exc))


class DTBLoaderPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_KEEP
    comment = help = 'Import device tree regions'
    wanted_name = 'DTBLoader'
    wanted_hotkey = 'Alt-F9'

    def init(self):
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        main()

    def term(self):
        pass


def PLUGIN_ENTRY():
    return DTBLoaderPlugin()


if __name__ == '__main__':
    main()
