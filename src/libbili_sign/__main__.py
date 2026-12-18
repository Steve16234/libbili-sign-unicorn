"""python -m libbili_sign — print demo sign computation."""

from .core import VARIANTS, key_of, sign


def main():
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


if __name__ == "__main__":
    main()
