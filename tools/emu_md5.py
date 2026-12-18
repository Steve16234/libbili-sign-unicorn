"""Run sub_18FF0 (the MD5 wrapper) in isolation and compare with hashlib.

Verifies:  sign = md5(data || "%08x%08x%08x%08x" % key)   ->  32 lowercase hex
"""
import hashlib
import struct
import sys

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import (
    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_TPIDR_EL0,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
)

SO = r"C:\Users\Administrator\Desktop\libbili.so"
FUNC = 0x18FF0
LR_SENT = 0x60000000
STACK = 0x70000000
STACK_SZ = 0x00200000
TLS = 0x71000000
OUT = 0x73000000
DATA = 0x73001000
KEY = 0x73002000
PAGE = 0x1000

DATA_STR = b"appkey=android&build=100&ts=1733300000&mobi_app=android"
KEY_DWORDS = [0xA0488E48, 0xF5DD03B7, 0xA1CE6983, 0x59B43E04]


def main():
    with open(SO, "rb") as fh:
        elf = ELFFile(fh)
        segs = [(int(s["p_vaddr"]), int(s["p_filesz"]), int(s["p_memsz"]), s.data())
                for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        plt_names = []
        relocs = []
        for sec in elf.iter_sections():
            if sec["sh_type"] not in ("SHT_RELA", "SHT_REL"):
                continue
            try:
                symtab = elf.get_section(sec["sh_link"]) if sec["sh_link"] else None
            except Exception:
                symtab = None
            is_plt = sec.name == ".rela.plt"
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
                    if is_plt and sym is not None:
                        plt_names.append(sym.name)
                    if val == 0:
                        continue
                else:
                    continue
                relocs.append((int(rel["r_offset"]), val & 0xFFFFFFFFFFFFFFFF))

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    ranges = []
    for vaddr, filesz, memsz, data in segs:
        start = vaddr & ~(PAGE - 1)
        end = (vaddr + max(memsz, filesz) + PAGE) & ~(PAGE - 1)
        uc.mem_map(start, end - start)
        if filesz:
            uc.mem_write(vaddr, data[:filesz])
        ranges.append((start, end))

    for off, val in relocs:
        try:
            uc.mem_write(off, struct.pack("<Q", val))
        except Exception:
            pass

    for base, size in ((STACK, STACK_SZ), (TLS, PAGE)):
        try:
            uc.mem_map(base, size)
        except Exception:
            pass
    uc.mem_map(LR_SENT, PAGE)
    for base in (OUT, DATA, KEY):
        uc.mem_map(base, PAGE)

    uc.mem_write(DATA, DATA_STR + b"\x00")
    uc.mem_write(KEY, struct.pack("<4I", *KEY_DWORDS))
    uc.mem_write(OUT, b"\x00" * 64)
    uc.mem_write(TLS + 40, struct.pack("<Q", 0x1122334455667788))

    # PLT stubs: entry i at 0x7FA0 + 16*(i+1)
    plt_map = {}
    for i, name in enumerate(plt_names):
        plt_map[0x7FC0 + 16 * i] = name
    print("plt entries:", len(plt_names), "| memset@", [hex(a) for a, n in plt_map.items() if n == "memset"])

    calls = []
    state = {"ret": False}

    def cstr(addr, limit=256):
        out = bytearray()
        for i in range(limit):
            b = uc.mem_read(addr + i, 1)[0]
            if b == 0:
                break
            out.append(b)
        return bytes(out)

    def on_code(uc_, addr, size, _u):
        if addr == LR_SENT:
            state["ret"] = True
            uc_.emu_stop()
            return
        name = plt_map.get(addr)
        if name is None:
            return
        calls.append(name)
        a0 = uc_.reg_read(UC_ARM64_REG_X0)
        a1 = uc_.reg_read(UC_ARM64_REG_X1)
        a2 = uc_.reg_read(UC_ARM64_REG_X2)
        if name == "memset":
            uc_.mem_write(a0, bytes([a1 & 0xFF]) * a2)
            uc_.reg_write(UC_ARM64_REG_X0, a0)
        elif name in ("memcpy", "memmove"):
            uc_.mem_write(a0, bytes(uc_.mem_read(a1, a2)))
            uc_.reg_write(UC_ARM64_REG_X0, a0)
        elif name == "strlen":
            uc_.reg_write(UC_ARM64_REG_X0, len(cstr(a0)))
        elif name == "sprintf":
            # format strings live in .data and are still encrypted here, so key off the address
            if a1 == 0xD8844:
                s = b"%08x" % (a2 & 0xFFFFFFFF)
            elif a1 == 0xD8CBC:
                s = b"%02x" % (a2 & 0xFF)
            else:
                raise RuntimeError(f"unexpected format ptr {a1:#x}")
            uc_.mem_write(a0, s + b"\x00")
            uc_.reg_write(UC_ARM64_REG_X0, len(s))
        else:
            raise RuntimeError(f"unstubbed import: {name}")
        # skip the stub's body: return to LR
        uc_.reg_write(UC_ARM64_REG_PC, uc_.reg_read(UC_ARM64_REG_LR))

    uc.hook_add(UC_HOOK_CODE, on_code)

    uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SZ - 0x1000)
    uc.reg_write(UC_ARM64_REG_LR, LR_SENT)
    uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)
    uc.reg_write(UC_ARM64_REG_X0, OUT)
    uc.reg_write(UC_ARM64_REG_X1, DATA)
    uc.reg_write(UC_ARM64_REG_X2, len(DATA_STR))
    uc.reg_write(UC_ARM64_REG_X3, KEY)

    try:
        uc.emu_start(FUNC, LR_SENT, count=50_000_000)
    except Exception as exc:
        print("emulation error:", type(exc).__name__, exc, "pc=", hex(uc.reg_read(UC_ARM64_REG_PC)))
    print("returned:", state["ret"], "| import calls:", {n: calls.count(n) for n in set(calls)})

    got = cstr(OUT, 64).decode("ascii", "replace")
    expect_input = DATA_STR + b"".join(b"%08x" % (k & 0xFFFFFFFF) for k in KEY_DWORDS)
    expect = hashlib.md5(expect_input).hexdigest()
    print("native  :", got)
    print("python  :", expect)
    print("input   :", expect_input.decode())
    print("MATCH   :", got == expect)


if __name__ == "__main__":
    main()
