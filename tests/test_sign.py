"""Tests for libbili_sign core algorithm."""

import pytest

from libbili_sign import sign, key_of, lookup


def test_lookup():
    assert lookup("1d8b6e7d45233436", "names_d85c0") == 0
    assert lookup("bb3101000e232e27", "names_d85c0") == 1
    assert lookup("not-an-appkey", "names_d85c0") == -1


def test_key_of():
    idx, key = key_of("1d8b6e7d45233436")
    assert idx == 0
    assert key == [0x560c52cc, 0xd288fed0, 0x45859ed1, 0x8bffd973]

    idx, key = key_of("1d8b6e7d45233436", variant="t1")
    assert idx == 0  # verify against tables; adjust if different


def test_key_of_unknown():
    with pytest.raises(KeyError):
        key_of("ffffffffffffffff")


def test_sign_reference():
    raw = "appkey=1d8b6e7d45233436&build=8000200&mobi_app=android&ts=1786939135"
    assert sign(raw, "1d8b6e7d45233436") == "b9798bbbb843f8a6d5f294cc51d53ed8"


def test_sign_is_lowercase_hex():
    raw = "a=1&b=2"
    result = sign(raw, "1d8b6e7d45233436")
    assert len(result) == 32
    assert result == result.lower()
    assert all(c in "0123456789abcdef" for c in result)
