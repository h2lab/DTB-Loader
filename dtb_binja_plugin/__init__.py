"""Import device-tree regions into a Binary Ninja view."""
import sys
from pathlib import Path

import binaryninja as bn

# The user plugins directory may contain a symlink to this package.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dtb_regions import read_regions


_RW = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable
_DATA = bn.SectionSemantics.ReadWriteDataSectionSemantics


def _overlaps(items, start, end):
    return (item for item in items if item.start < end and start < item.end)


def _segment_matches(segment, start, end):
    return (segment is not None and segment.start == start and segment.end == end
            and not segment.auto_defined and segment.data_length == 0
            and segment.readable and segment.writable and not segment.executable)


def _section_matches(section, start, end):
    return (section is not None and section.start == start and section.end == end
            and not section.auto_defined and section.semantics == _DATA)


def _symbol_matches(symbols, name, start):
    return (len(symbols) == 1 and symbols[0].raw_name == name
            and symbols[0].address == start and symbols[0].type == bn.SymbolType.DataSymbol)


def import_dtb(view, path) -> int:
    """Add unbacked RW regions; return their number, or raise before committing."""
    regions = read_regions(path)  # The core guarantees unique names and disjoint ranges.
    segments, sections = view.segments, view.sections
    mapped = view.mapped_address_ranges  # Includes views without explicit segments.
    bits = view.address_size * 8
    # Both the length and the exclusive end must fit BN's uint64_t API.
    limit = min(1 << bits, (1 << 64) - 1)
    pending = []
    for name, start, size in regions:
        end = start + size
        if end > limit:
            raise ValueError('%s outside representable %d-bit address range' % (name, bits))
        label = 'DTB_' + name
        segs = list(_overlaps(segments, start, end))
        sects = list(_overlaps(sections.values(), start, end))
        named = view.get_symbols_by_raw_name(name)
        local = view.get_symbols(start, size)
        if (len(segs) == 1 and _segment_matches(segs[0], start, end)
                and len(sects) == 1 and _section_matches(sections.get(label), start, end)
                and _symbol_matches(named, name, start) and _symbol_matches(local, name, start)):
            continue
        if segs or sects or label in sections or named or local or any(_overlaps(mapped, start, end)):
            raise ValueError('existing mapping, section or symbol conflicts with ' + name)
        pending.append((name, label, start, size))

    if pending:
        with view.undoable_transaction():
            for name, label, start, size in pending:
                end = start + size
                # BN's setters return None even when the core rejects a change.
                view.add_user_segment(start, size, 0, 0, _RW)
                if not _segment_matches(view.get_segment_at(start), start, end):
                    raise RuntimeError('cannot create segment for ' + name)
                view.add_user_section(label, start, size, _DATA)
                if not _section_matches(view.get_section_by_name(label), start, end):
                    raise RuntimeError('cannot create section ' + label)
                view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, start, name))
                if not _symbol_matches(view.get_symbols(start, 1), name, start):
                    raise RuntimeError('cannot create symbol ' + name)
    return len(pending)


def _run(view):
    path = bn.get_open_filename_input('Import device tree regions', '*.dtb')
    if path:
        try:
            count = import_dtb(view, path)
        except (OSError, ValueError, RuntimeError) as exc:
            bn.log_error('DTB: ' + str(exc))
        else:
            bn.log_info('DTB: created %d regions' % count)


bn.PluginCommand.register('DTB Loader\\Import device tree regions',
                          'Import device tree regions from a DTB file', _run)
