# DTB-Loader for IDA, Ghidra and Binary Ninja

From the directory containing this README, initialize the bundled Python parser
with `git submodule update --init pyfdt`. Install the device tree compiler with
`brew install dtc` (macOS) or `sudo apt install device-tree-compiler` (Debian/Ubuntu).
Make `dtc` available on the host application's PATH, or launch the application
with `DTC` set to the absolute path of the executable. No shell is invoked.

The shared Python core decompiles **every** input with `dtc -I dtb -O dts`,
then pipes that DTS through `dtc -I dts -O dtb` for decoding by pyfdt. It
creates no intermediate files and does not fall back to reading the original
blob. A compiler failure or invalid input stops the import before database edits.
In IDA, choose **File → Script file** and run `DTB-Loader-IDA.py`. In Ghidra,
start with PyGhidra enabled, add this directory to the Script Manager's script
directories, and run `DTB-Loader-Ghidra.py`. Select a `.dtb` for the open program.

In Binary Ninja, link `dtb_binja_plugin` from this checkout into your user
plugins directory and restart the application. Keep the checkout and its
`pyfdt` submodule together. From a headless script with this checkout on
`PYTHONPATH`, call `dtb_binja_plugin.import_dtb(view, path)` on the open view.
The return value is the number of newly created regions; repeating the same
import returns zero.

Each translated, nonempty `reg` tuple becomes one uninitialized data segment
(IDA), memory block (Ghidra), or unbacked segment and `DTB_<name>` section
(Binary Ninja), with a label at its
start. Names come from the node before `@`; subsequent tuples get `_1`, `_2`,
etc. Addresses and byte sizes come from the parent bus's cell widths, not the
unit address in the node name. Nested numeric `ranges` are translated up to the
root; empty `ranges` means identity. Unmapped intervals, nodes below buses
without `ranges`, disabled nodes, and binding-specific child addresses wider
than two cells (e.g. PCI) are omitted. Use a byte-addressed database wide enough
for the translated addresses. Conflicting ranges are not merged or overwritten.
An identical import can be repeated. No code, functions or cross-references are
created or renamed.

## Targeted synthetic checks (macOS/Homebrew)

From the directory containing this README, run the core checks with Python 3
and `dtc` (no IDA or Ghidra installation needed):

```sh
python3 -m unittest discover -s tests -p test_regions.py
```

For the integration checks, install the respective host (and `cc` for IDA):

```sh
IDAT='/Applications/IDA Professional 9.0.app/Contents/MacOS/idat64' python3 tests/verify.py ida
GHIDRA_INSTALL_DIR="$(brew --prefix ghidra)/libexec" /tmp/h2lab-compat-pyghidra/bin/python tests/verify.py ghidra
python3 tests/verify.py binja
```

The Binary Ninja check launches the application's bundled `bnpython3`. Set
`BINJA_PYTHON` and `BINJA_API` if your installation is in another location.

The second command uses a Python virtual environment with the host's PyGhidra
package. To create it if needed:

```sh
python3 -m venv /tmp/h2lab-compat-pyghidra
/tmp/h2lab-compat-pyghidra/bin/python -m pip install "$(brew --prefix ghidra)"/libexec/Ghidra/Features/PyGhidra/pypkg/dist/pyghidra-*.whl
```

The tests compile `tests/regions.dts` and create disposable 64-bit databases.
They check labels, starts above 4 GiB, non-aligned sizes, multiple tuples,
nested translation, excluded regions and repeat import against host APIs.
