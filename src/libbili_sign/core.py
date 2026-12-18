"""libbili sign — reconstructed from libbili.so (IDA static analysis + unicorn emulation).

    sign = md5( rawParams + "%08x%08x%08x%08x" % key )

    rawParams : 排序后的 query（不含 sign），由 Java 侧 SignedQuery.rawParams 给出
    key       : keytab[idx], keytab[idx+19], keytab[idx+38], keytab[idx+57]   (u32, LE)
    idx       : appkey 在 nametab 中的下标

入口选择（sub_15C10 / sub_1605C 实测）：
    LibBili.s(map)        -> so(map, 0, 0) -> names_d85c0 + keys_c0cc0   ← 常用
    t1 == 1              -> names_d8528 + keys_c0b90
    t2 不参与选择
"""
import hashlib
import json
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_HERE, "bili_tables.json"), encoding="utf-8") as fh:
    _T = json.load(fh)

NAMES = _T["names"]
KEYS = _T["keys"]

VARIANTS = {
    # variant name -> (names table, keys table)
    "s": ("names_d85c0", "keys_c0cc0"),      # LibBili.s(map) == so(map, 0, 0)
    "t1": ("names_d8528", "keys_c0b90"),     # so(map, 1, *)
}


def lookup(appkey: str, names_table: str):
    rows = NAMES[names_table]
    try:
        return rows.index(appkey)
    except ValueError:
        return -1


def key_of(appkey: str, variant: str = "s"):
    nt, kt = VARIANTS[variant]
    idx = lookup(appkey, nt)
    if idx < 0:
        raise KeyError(f"{appkey!r} not in {nt}")
    return idx, KEYS[kt][idx]


def sign(raw_params: str, appkey: str, variant: str = "s") -> str:
    idx, key = key_of(appkey, variant)
    data = raw_params + "".join(f"{k & 0xffffffff:08x}" for k in key)
    return hashlib.md5(data.encode()).hexdigest()


if __name__ == "__main__":
    print("variants:")
    for v, (nt, kt) in VARIANTS.items():
        print(f"  {v}: {nt} + {kt}")

    demo = "1d8b6e7d45233436"
    idx, key = key_of(demo)
    print(f"\n{demo}: idx={idx} key=" + " ".join(f"{k:08x}" for k in key))

    raw = "appkey=1d8b6e7d45233436&build=8000200&mobi_app=android&ts=1786939135"
    print("raw :", raw)
    print("data:", raw + "".join(f"{k:08x}" for k in key))
    print("sign:", sign(raw, demo))

    for ak in ("bb3101000e232e27", "4409e2ce8ffd12b8", "f3dd8d360df3ee70"):
        i, k = key_of(ak)
        print(f"{ak}: idx={i} key[0]={k[0]:08x}")

    print("\nnotes:")
    print("  - names_d8490 / keys_c0a60 (e.g. 57263273bc6b67f6) is unreachable in this build")
    print("  - index 18 duplicates index 4 in every table")
