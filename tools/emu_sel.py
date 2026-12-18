"""Ask the obfuscated selectors which table they return for each (t1, t2)."""
import struct

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import (
    UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_TPIDR_EL0,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
)

SO = r"C:\Users\Administrator\Desktop\libbili.so"
LR_SENT = 0x60000000
STACK = 0x70000000
STACK_SZ = 0x00200000
TLS = 0x71000000
PAGE = 0x1000

FUNCS = [("names", 0x15C10), ("keys", 0x1605C)]
TABLES = {
    0xD8490: "names_d8490", 0xD8528: "names_d8528", 0xD85C0: "names_d85c0",
    0xC0A60: "keys_c0a60", 0xC0B90: "keys_c0b90", 0xC0CC0: "keys_c0cc0",
}


def main():
    with open(SO, "rb") as fh:
        elf = ELFFile(fh)
        segs = [(int(s["p_vaddr"]), int(s["p_filesz"]), int(s["p_memsz"]), s.data())
                for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        relocs = []
        for sec in elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            try:
                symtab = elf.get_section(sec["sh_link"]) if sec["sh_link"] else None
            except Exception:
                symtab = None
            for rel in sec.iter_relocations():
                rtype = int(rel["r_info_type"])
                addend = int(rel["r_addend"] or 0) if rel.is_RELA() else 0
                sym = symtab.get_symbol(int(rel["r_info_sym"])) if symtab else None
                if rtype == 1027:
                    val = addend
                elif rtype == 257:
                    val = int(sym["st_value"]) + addend if sym else addend
                elif rtype in (1025, 1026):
                    val = int(sym["st_value"]) if sym else 0
                else:
                    continue
                relocs.append((int(rel["r_offset"]), val & 0xFFFFFFFFFFFFFFFF))

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for vaddr, filesz, memsz, data in segs:
        start = vaddr & ~(PAGE - 1)
        end = (vaddr + max(memsz, filesz) + PAGE) & ~(PAGE - 1)
        uc.mem_map(start, end - start)
        if filesz:
            uc.mem_write(vaddr, data[:filesz])
    for off, val in relocs:
        try:
            uc.mem_write(off, struct.pack("<Q", val))
        except Exception:
            pass
    uc.mem_map(STACK, STACK_SZ)
    uc.mem_map(TLS, PAGE)
    uc.mem_map(LR_SENT, PAGE)
    uc.mem_write(TLS + 40, struct.pack("<Q", 0x1122334455667788))

    init = bytes(uc.mem_read(0x0D6EB8, 0x170))
    decoders = [struct.unpack_from("<Q", init, i)[0] for i in range(0, 0x170, 8)]
    decoders = [d for d in decoders if d]

    def run(addr, a1, a2, limit=3_000_000):
        uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SZ - 0x1000)
        uc.reg_write(UC_ARM64_REG_LR, LR_SENT)
        uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)
        uc.reg_write(UC_ARM64_REG_X0, a1)
        uc.reg_write(UC_ARM64_REG_X1, a2)
        uc.reg_write(UC_ARM64_REG_X2, 0)
        uc.reg_write(UC_ARM64_REG_X3, 0)
        uc.emu_start(addr, LR_SENT, count=limit)

    def on_code(uc_, addr, size, _u):
        if addr == LR_SENT:
            uc_.emu_stop()

    uc.hook_add(UC_HOOK_CODE, on_code)

    for d in decoders:
        try:
            run(d, 0, 0)
        except Exception:
            pass

    print("t1 t2 | names table | keys table")
    pairs = set()
    for t1 in (0, 1, 2, 3, 4):
        for t2 in (0, 1):
            out = []
            for label, addr in FUNCS:
                try:
                    run(addr, t1, t2)
                    ptr = uc.reg_read(UC_ARM64_REG_X0)
                except Exception as exc:
                    ptr = f"ERR {exc}"
                out.append(ptr)
            n, k = out
            print(f" {t1}  {t2} | {TABLES.get(n, hex(n) if isinstance(n, int) else n):12s} | "
                  f"{TABLES.get(k, hex(k) if isinstance(k, int) else k)}")
            pairs.add((n, k))
    print("\ndistinct pairs:", len(pairs))


if __name__ == "__main__":
    main()
