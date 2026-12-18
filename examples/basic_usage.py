"""Basic usage example for libbili_sign."""

from libbili_sign import sign, key_of

raw = "appkey=1d8b6e7d45233436&build=8000200&mobi_app=android&ts=1786939135"
appkey = "1d8b6e7d45233436"

print(f"Appkey: {appkey}")
idx, key = key_of(appkey)
print(f"Index : {idx}")
print(f"Key   : {' '.join(f'{k:08x}' for k in key)}")
print(f"Sign  : {sign(raw, appkey)}")
