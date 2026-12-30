# Import byte-addressed regions from a Flattened Device Tree.
# @category Memory
# @runtime PyGhidra
import sys
from pathlib import Path

from ghidra.program.model.symbol import SourceType

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dtb_regions import read_regions


def import_dtb(program, path):
    regions = read_regions(path)
    memory = program.getMemory()
    symbols = program.getSymbolTable()
    space = program.getAddressFactory().getDefaultAddressSpace()
    if space.getAddressableUnitSize() != 1:
        raise ValueError('DTB physical addresses require a byte-addressed default space')
    pending = []
    for name, addr, size in regions:
        if addr + size > 1 << space.getSize():
            raise ValueError(name + ' outside ' + space.getName())
        start = space.getAddress(hex(addr)[2:])
        end = space.getAddress(hex(addr + size - 1)[2:])
        block = memory.getBlock(start)
        if (block and block.getName() == name and block.getStart() == start and
                block.getEnd() == end and symbols.getGlobalSymbol(name, start)):
            continue
        if memory.intersects(start, end) or memory.getBlock(name):
            raise ValueError('existing memory conflicts with ' + name)
        pending.append((name, start, size))
    if not pending:
        return 0
    tx = program.startTransaction('Import DTB regions')
    success = False
    try:
        for name, start, size in pending:
            block = memory.createUninitializedBlock(name, start, size, False)
            block.setRead(True)
            block.setWrite(True)
            block.setExecute(False)
            symbols.createLabel(start, name, SourceType.IMPORTED)
        success = True
    finally:
        program.endTransaction(tx, success)
    return len(pending)


if __name__ == '__main__':
    args = getScriptArgs()
    path = args[0] if args else askFile('Device tree blob', 'Import').getAbsolutePath()
    print('DTB: created %d regions' % import_dtb(currentProgram, str(path)))
