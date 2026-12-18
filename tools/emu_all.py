"""Emulate every .datadiv_decode function from libbili.so's .init_array,
then scan the decrypted data for the JNINativeMethod table.

Usage: uv run --no-project --python 3.12 --with unicorn --with pyelftools python emu_all.py
"""
import os
import struct
import sys

from elftools.elf.elffile import ELFFile
from unicorn import (
    Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_ALL,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_TPIDR_EL0,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
)

SO = r"C:\Users\Administrator\Desktop\libbili.so"
LR_SENT = 0x60000000
STACK = 0x70000000
STACK_SZ = 0x200000
TLS = 0x71000000
PAGE = 0x1000

INIT_ARRAY = (0x0D6EB8, 0x0D7028)
TEXT = (0x00008470, 0x000C0A48)
RODATA = (0x000C0A50, 0x000C1528)


def align_down(x, a=PAGE):
    return x & ~(a - 1)


def main():
    with open(SO, "rb") as fh:
        elf = ELFFile(fh)
        segs = []
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            segs.append((int(seg["p_vaddr"]), int(seg["p_filesz"]),
                         int(seg["p_memsz"]), seg.data()))
        relocs = []
        for sec in elf.iter_sections():
            if sec["sh_type"] not in ("SHT_RELA", "SHT_REL"):
                continue
            try:
                symtab = elf.get_section(sec["sh_link"]) if sec["sh_link"] else None
            except Exception:
                symtab = None
            try:
                for rel in sec.iter_relocations():
                    rtype = int(rel["r_info_type"])
                    addend = int(rel["r_addend"] or 0) if rel.is_RELA() else 0
                    if rtype == 1027:  # R_AARCH64_RELATIVE
                        value = addend
                    elif rtype == 257:  # R_AARCH64_ABS64
                        sym = symtab.get_symbol(int(rel["r_info_sym"])) if symtab else None
                        value = (int(sym["st_value"]) + addend) if sym else addend
                    elif rtype in (1025, 1026):  # GLOB_DAT / JUMP_SLOT
                        sym = symtab.get_symbol(int(rel["r_info_sym"])) if symtab else None
                        value = int(sym["st_value"]) if sym else 0
                        if value == 0:
                            continue  # external import: keep as-is
                    else:
                        continue
                    relocs.append((int(rel["r_offset"]), value & 0xFFFFFFFFFFFFFFFF))
            except Exception:
                continue

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    ranges = []
    for vaddr, filesz, memsz, data in segs:
        start = align_down(vaddr)
        end = align_down(vaddr + max(memsz, filesz) + PAGE, PAGE)
        uc.mem_map(start, end - start)
        if filesz:
            uc.mem_write(vaddr, data[:filesz])
        ranges.append((start, end - start))

    init_ptrs = []
    raw_init = bytes(uc.mem_read(INIT_ARRAY[0], INIT_ARRAY[1] - INIT_ARRAY[0]))
    for i in range(0, len(raw_init), 8):
        p = struct.unpack_from("<Q", raw_init, i)[0]
        if p:
            init_ptrs.append(p)
    print(f"init_array entries (pre-reloc): {len(init_ptrs)}")

    applied = 0
    for off, add in relocs:
        try:
            uc.mem_write(off, struct.pack("<Q", add))
            applied += 1
        except Exception:
            pass
    print(f"applied {applied} RELATIVE relocations")

    init_ptrs = []
    raw_init = bytes(uc.mem_read(INIT_ARRAY[0], INIT_ARRAY[1] - INIT_ARRAY[0]))
    for i in range(0, len(raw_init), 8):
        p = struct.unpack_from("<Q", raw_init, i)[0]
        if p:
            init_ptrs.append(p)
    print(f"init_array entries: {len(init_ptrs)}")
    uc.mem_map(STACK, STACK_SZ)
    uc.mem_map(TLS, PAGE)
    uc.mem_map(LR_SENT, PAGE, UC_PROT_ALL)
    uc.mem_write(TLS + 40, struct.pack("<Q", 0x1122334455667788))

    # snapshot every mapped range before decryption
    before = {r: bytes(uc.mem_read(r[0], r[1])) for r in ranges}

    stop = {"why": None}
    outside = []

    def on_code(uc_, addr, size, _user):
        if addr == LR_SENT:
            stop["why"] = "ret"
            uc_.emu_stop()
            return
        if not (0x0 <= addr < 0x0DC600):
            outside.append(addr)
            stop["why"] = f"outside {addr:#x}"
            uc_.emu_stop()

    uc.hook_add(UC_HOOK_CODE, on_code)

    ok, failed = 0, []
    for idx, fn in enumerate(init_ptrs):
        stop["why"] = None
        uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SZ - 0x1000)
        uc.reg_write(UC_ARM64_REG_LR, LR_SENT)
        uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)
        for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                  UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7):
            uc.reg_write(r, 0)
        try:
            uc.emu_start(fn, LR_SENT, count=20_000_000)
            ok += 1
        except Exception as exc:
            failed.append((fn, type(exc).__name__, str(exc)[:80], stop["why"]))
    print(f"ran ok={ok} failed={len(failed)}")
    for fn, t, m, why in failed[:10]:
        print(f"  FAIL {fn:#x} {t}: {m} ({why})")

    after = {r: bytes(uc.mem_read(r[0], r[1])) for r in ranges}
    diffs = []
    for r in ranges:
        b, a = before[r], after[r]
        i = 0
        while i < len(b):
            if b[i] != a[i]:
                j = i
                while j < len(b) and b[j] != a[j]:
                    j += 1
                diffs.append((r[0] + i, r[0] + j))
                i = j
            else:
                i += 1
    print(f"\nchanged ranges: {len(diffs)}")
    tot = sum(b - a for a, b in diffs)
    print(f"changed bytes: {tot}")
    for a, b in diffs[:20]:
        print(f"  {a:#08x}-{b:#08x} ({b-a} bytes)")

    def read(addr, n):
        for start, size in ranges:
            if start <= addr and addr + n <= start + size:
                return bytes(uc.mem_read(addr, n))
        raise ValueError(f"unmapped {addr:#x}")

    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "libbili_decrypted.bin"), "wb") as out:
        for start, size in sorted(ranges):
            out.write(bytes(uc.mem_read(start, size)))
    print("\nwrote libbili_decrypted.bin")

    # scan .data/.bss for JNINativeMethod triples
    print("\n== candidate native tables ==")
    def str_at(addr, n=40):
        try:
            b = read(addr, n)
        except Exception:
            return None
        head = b.split(b"\x00")[0]
        if not head or any(not (32 <= x < 127) for x in head):
            return None
        return head.decode("utf-8", "replace")

    print("\n== native entries (sig starts with '(') ==")
    hits = 0
    for ea in range(0x0D8000, 0x0DC328 - 24, 8):
        try:
            a, b, c = struct.unpack("<QQQ", read(ea, 24))
        except Exception:
            continue
        sig = str_at(b, 48)
        if sig and sig.startswith("(") and TEXT[0] <= c < TEXT[1]:
            print(f"  {ea:#08x}: name={str_at(a, 32)!r} sig={sig!r} fn={c:#08x}")
            hits += 1
    print("total:", hits)

    print("\n== qwords 0xd7ff0..0xd8160 ==")
    for ea in range(0x0D7FF0, 0x0D8160, 8):
        v = struct.unpack("<Q", read(ea, 8))[0]
        tag = ""
        if TEXT[0] <= v < TEXT[1]:
            tag = "CODE"
        else:
            s = str_at(v, 32)
            if s:
                tag = f'STR:"{s}"'
        print(f"  {ea:#08x}  {v:#018x}  {tag}")

    # ASCII strings in the decrypted data segment
    lo, hi = 0x0D8000, 0x0DC328
    print("\n== strings in .data ==")
    blob = read(lo, hi - lo)
    cur, start = [], None
    out_lines = []
    for i, byte in enumerate(blob):
        if 32 <= byte < 127:
            if start is None:
                start = i
            cur.append(chr(byte))
        else:
            if start is not None and len(cur) >= 4:
                out_lines.append((lo + start, "".join(cur)))
            cur, start = [], None
    if start is not None and len(cur) >= 4:
        out_lines.append((lo + start, "".join(cur)))
    for addr, s in out_lines[:70]:
        print(f"  {addr:#08x}  {s[:100]}")

    # qwords that look like code pointers
    print("\n== code pointers in .data ==")
    ptrs = []
    for i in range(0, len(blob) - 8, 8):
        v = struct.unpack_from("<Q", blob, i)[0]
        if TEXT[0] <= v < TEXT[1]:
            ptrs.append((lo + i, v))
    print("count:", len(ptrs))
    for addr, v in ptrs[:40]:
        print(f"  {addr:#08x} -> {v:#08x} ({db_name_lookup(v)})")


    print("\n== strings 0xd8c00..0xd8d00 ==")
    raw = read(0x0D8C00, 0x100)
    cur, st = [], None
    for i, byte in enumerate(raw):
        if 32 <= byte < 127 or byte == 0:
            if st is None:
                st = i
            cur.append(chr(byte) if byte else "\\0")
        else:
            if st is not None and len(cur) >= 2:
                print(f"  {0x0D8C00 + st:#08x}  {''.join(cur)!r}")
            cur, st = [], None


    print("\n== appkey 名表 ==")
    tables = {}
    for arr in (0x0D8490, 0x0D8528, 0x0D85C0):
        print(f"-- {arr:#x} --")
        names = []
        for i in range(19):
            try:
                p = struct.unpack("<Q", read(arr + 8 * i, 8))[0]
                s = read(p, 40).split(b"\x00")[0].decode("ascii", "replace")
            except Exception:
                s = "?"
            names.append(s)
            print(f"  [{i:2d}] {s}")
        tables[f"names_{arr:x}"] = names

    keys = {}
    for base in (0x0C0A60, 0x0C0CC0):
        print(f"-- key {base:#x} --")
        rows = []
        for i in range(19):
            ks = []
            for off in (0, 19, 38, 57):
                try:
                    ks.append(struct.unpack("<I", read(base + 4 * (i + off), 4))[0])
                except Exception:
                    ks.append(0)
            rows.append(ks)
            print(f"  [{i:2d}] " + " ".join(f"{k:08x}" for k in ks))
        keys[f"keys_{base:x}"] = rows

    import json
    out = {"names": tables, "keys": keys}
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src", "libbili_sign", "bili_tables.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
    print("\nwrote bili_tables.json")


def db_name_lookup(_v):
    return "?"



if __name__ == "__main__":
    main()
