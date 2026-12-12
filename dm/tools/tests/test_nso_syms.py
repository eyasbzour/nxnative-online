"""nso_syms.py sdk_exports: the SDK surface is read from sdk and every subsdk<N> module, never main or rtld, so a game without an sdk module is surveyed too."""
import importlib.util
from pathlib import Path
import shutil
import struct
import tempfile
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('nso_syms', REPO / 'dm/tools/nso_syms.py')
assert spec is not None and spec.loader is not None
ns = importlib.util.module_from_spec(spec); spec.loader.exec_module(ns)


class SdkExports(unittest.TestCase):
    def exefs(self, *names):
        d = Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, d)
        for n in names: (d / n).write_bytes(b'')
        return d

    def test_modules_read(self):
        for names, want in [(('main', 'main.npdm', 'rtld', 'subsdk10', 'subsdk0', 'subsdk2', 'subsdk1'), ['subsdk0', 'subsdk1', 'subsdk2', 'subsdk10']),
                            (('main', 'rtld', 'sdk', 'subsdk9', 'subsdk_bad'), ['sdk', 'subsdk9']),
                            (('main', 'rtld'), [])]:
            seen = []
            def fake_exports(_e, m, log=seen):
                log.append(m)
                return {m + '_sym'}
            with mock.patch.object(ns, 'exports', fake_exports):
                got = ns.sdk_exports(str(self.exefs(*names)))
            self.assertEqual(seen, want); self.assertEqual(got, {m + '_sym' for m in want})

    def test_elf32_dynsyms_and_defined(self):
        # Minimal synthetic ELF32 MOD0 image: header -> MOD0 -> Elf32_Dyn -> Elf32_Sym -> strtab
        strtab_bytes = b'\0nvnBootstrapLoader\0nnMain\0'
        off_imp = 1
        off_exp = strtab_bytes.index(b'nnMain')
        mod0_off = 0x10
        dyn_off = 0x40
        sym_off = 0x80
        str_off = 0xc0
        img = bytearray(0x100)
        struct.pack_into('<I', img, 4, mod0_off)
        img[mod0_off:mod0_off + 4] = b'MOD0'
        struct.pack_into('<i', img, mod0_off + 4, dyn_off - mod0_off)
        # Elf32_Dyn: DT_SYMTAB(6), DT_STRTAB(5), DT_SYMENT(11)=16, DT_NULL(0)
        for idx, (t, v) in enumerate([(6, sym_off), (5, str_off), (11, 16), (0, 0)]):
            struct.pack_into('<iI', img, dyn_off + idx * 8, t, v)
        # Elf32_Sym[1]: undefined global import; Elf32_Sym[2]: defined global export
        struct.pack_into('<IIIBBH', img, sym_off + 16, off_imp, 0, 0, (1 << 4), 0, 0)
        struct.pack_into('<IIIBBH', img, sym_off + 32, off_exp, 0x1234, 0x40, (1 << 4) | 2, 0, 1)
        img[str_off:str_off + len(strtab_bytes)] = strtab_bytes
        raw = bytes(img)
        self.assertEqual(ns.dynsyms(raw), [('nvnBootstrapLoader', False, 1), ('nnMain', True, 1)])
        self.assertEqual(ns.defined(raw), {'nnMain': (0x1234, 0x40)})


if __name__ == '__main__':
    unittest.main()
