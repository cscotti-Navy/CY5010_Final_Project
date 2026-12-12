"""
test_my_cipher.py -- checks my_cipher.py.   Run:  python3 test_my_cipher.py

These tests check properties a correct cipher must have: decryption undoes
encryption, the DDT matches Kapalova et al. (2023) Table 8, and the avalanche
effect grows toward 32 of 64 bits.
"""
import random

import my_cipher as c

rng = random.Random(2026)

KAPALOVA_SBOX = [0x9, 0x2, 0xA, 0x4, 0x0, 0x6, 0x7, 0xD, 0x5, 0x1, 0x8, 0x3, 0xE, 0xF, 0xB, 0xC]

# Kapalova et al. (2023), Table 8: difference table for their S-box,
# rows dx = 1..15, columns dy = 1..15.
KAPALOVA_TABLE_8 = [
    [2, 0, 0, 2, 0, 2, 2, 0, 0, 2, 4, 0, 0, 2, 0],
    [0, 2, 4, 0, 2, 2, 2, 0, 0, 0, 2, 0, 2, 0, 0],
    [2, 2, 0, 2, 0, 2, 0, 2, 2, 0, 0, 0, 4, 0, 0],
    [0, 0, 2, 2, 0, 0, 0, 0, 4, 0, 2, 0, 2, 2, 2],
    [0, 2, 2, 2, 0, 0, 2, 2, 0, 2, 0, 0, 0, 0, 4],
    [0, 2, 0, 0, 0, 2, 0, 0, 0, 2, 0, 2, 2, 4, 2],
    [0, 0, 0, 4, 2, 0, 2, 0, 2, 2, 0, 2, 2, 0, 0],
    [2, 2, 2, 0, 0, 0, 2, 0, 2, 0, 0, 4, 0, 2, 0],
    [0, 0, 0, 0, 0, 2, 2, 4, 2, 0, 2, 2, 0, 0, 2],
    [4, 2, 0, 0, 2, 0, 0, 0, 2, 2, 2, 0, 0, 0, 2],
    [2, 0, 2, 0, 0, 0, 0, 2, 0, 4, 2, 2, 2, 0, 0],
    [2, 0, 0, 0, 2, 0, 4, 2, 0, 0, 0, 0, 2, 2, 2],
    [2, 0, 2, 2, 2, 4, 0, 0, 0, 0, 0, 2, 0, 0, 2],
    [0, 4, 0, 2, 2, 0, 0, 2, 0, 0, 2, 2, 0, 2, 0],
    [0, 0, 2, 0, 4, 2, 0, 2, 2, 2, 0, 0, 0, 2, 0],
]


def rand64():
    return rng.getrandbits(64)


# ------------------------------------------------------------------ Part 1
def test_design_data():
    assert sorted(c.SBOX) == list(range(16)), "SBOX must contain each of 0..15 exactly once"
    assert sorted(c.PERM) == list(range(64)), "PERM must contain each of 0..63 exactly once"
    # Good diffusion: the 4 bits that leave one nibble should land in 4 different nibbles.
    for n in range(16):
        targets = {c.PERM[4 * n + k] // 4 for k in range(4)}
        assert len(targets) == 4, f"bits of nibble {n} land in only {len(targets)} different nibbles"


def test_invert():
    for table in (c.SBOX, c.PERM, [2, 0, 1]):
        inv = c.invert(table)
        assert len(inv) == len(table), "inverse should be the same length"
        for i in range(len(table)):
            assert inv[table[i]] == i, f"inv[table[{i}]] should equal {i}"


def test_sbox_layer():
    assert c.sbox_layer(0, c.SBOX) == 0x9999999999999999, \
        "all-zero input: every nibble 0 should become SBOX[0]"
    for _ in range(50):
        x = rand64()
        expected = int("".join(f"{c.SBOX[int(ch, 16)]:X}" for ch in f"{x:016X}"), 16)
        got = c.sbox_layer(x, c.SBOX)
        assert got == expected, f"input {x:016X}: expected {expected:016X}, got {got:016X}"
    x = rand64()
    back = c.sbox_layer(c.sbox_layer(x, c.SBOX), c.invert(c.SBOX))
    assert back == x, "applying the inverse table should undo the layer"


def test_perm_layer():
    for i in range(64):
        got = c.perm_layer(1 << i, c.PERM)
        assert got == 1 << c.PERM[i], f"bit {i} should move to position {c.PERM[i]}"
    for _ in range(50):
        x = rand64()
        y = c.perm_layer(x, c.PERM)
        assert bin(x).count("1") == bin(y).count("1"), "a permutation must not change how many bits are set"
        assert c.perm_layer(y, c.invert(c.PERM)) == x, "inverse permutation should undo the layer"


def test_key_schedule():
    for key in (0, 1, (1 << 64) - 1, rand64()):
        ks = c.key_schedule(key)
        assert len(ks) == c.ROUNDS + 1, f"expected {c.ROUNDS + 1} round keys, got {len(ks)}"
        assert all(0 <= k < 1 << 64 for k in ks), "every round key must fit in 64 bits"
        assert len(set(ks)) == len(ks), f"round keys repeat for master key {key:#x}; mix the round number in"
        assert c.key_schedule(key) == ks, "key schedule must give the same answer each time"
    assert c.key_schedule(5) != c.key_schedule(6), "different master keys must give different schedules"
    assert len(c.key_schedule(rand64(), rounds=4)) == 5, "rounds=4 should give 5 round keys"


def test_encrypt_decrypt():
    for _ in range(300):
        block, key = rand64(), rand64()
        ct = c.encrypt_block(block, key)
        assert 0 <= ct < 1 << 64, "ciphertext must fit in 64 bits"
        assert c.decrypt_block(ct, key) == block, f"round trip failed for block {block:016X} key {key:016X}"
    block, key = rand64(), rand64()
    assert c.encrypt_block(block, key) != block, "ciphertext should differ from plaintext"
    assert c.encrypt_block(block, key) == c.encrypt_block(block, key), "encryption must be repeatable"
    assert c.encrypt_block(block, key) != c.encrypt_block(block, key ^ 1), "a different key must give a different ciphertext"
    for r in (1, 3, 7):
        ct = c.encrypt_block(block, key, rounds=r)
        assert c.decrypt_block(ct, key, rounds=r) == block, f"round trip failed with rounds={r}"


# ------------------------------------------------------------------ Part 2
def test_ddt():
    d = c.ddt(c.SBOX)
    assert len(d) == 16 and all(len(row) == 16 for row in d), "DDT must be 16 x 16"
    assert d[0] == [16] + [0] * 15, "row dx=0: all 16 inputs give output difference 0"
    for dx in range(16):
        assert sum(d[dx]) == 16, f"row {dx} should add up to 16"
        assert all(v % 2 == 0 for v in d[dx]), f"row {dx}: entries must all be even"
    for dx in range(1, 16):
        assert d[dx][0] == 0, f"dx={dx}: a bijective S-box can't give output difference 0"
    if c.SBOX == KAPALOVA_SBOX:
        for dx in range(1, 16):
            for dy in range(1, 16):
                assert d[dx][dy] == KAPALOVA_TABLE_8[dx - 1][dy - 1], \
                    f"dx={dx}, dy={dy}: you have {d[dx][dy]}, Kapalova Table 8 has {KAPALOVA_TABLE_8[dx - 1][dy - 1]}"


def test_avalanche():
    result = c.avalanche_by_round(rand64(), max_rounds=10, trials=100)
    assert len(result) == 10, "should return one number per round"
    assert result[0] < 12, f"after 1 round the change should still be small, got {result[0]:.1f}"
    assert 28 <= result[-1] <= 36, f"after 10 rounds the average should be near 32, got {result[-1]:.1f}"
    assert result[0] < result[2] < result[-1], "the spread should grow as rounds are added"
    print("        avalanche by round:", " ".join(f"{v:.1f}" for v in result))


def test_my_own_checks():
    # the quick checks I originally wrote at the bottom of my_cipher.py
    assert c.invert([3, 0, 2, 1]) == [1, 3, 2, 0]
    for i in range(16):
        assert c.INV_SBOX[c.SBOX[i]] == i
    x = 0x0123456789ABCDEF
    k = 0xFEDCBA9876543210
    ct = c.encrypt_block(x, k)
    assert ct != x
    assert 0 <= ct < 2**64
    assert c.encrypt_block(x, k) == ct
    assert c.encrypt_block(x, k ^ 1) != ct
    ks = c.key_schedule(0x0123456789ABCDEF)
    assert len(ks) == 11
    assert len(set(ks)) == 11
    assert len(set(c.key_schedule(0))) == 11
    assert all(0 <= k < 2**64 for k in ks)
    assert c.sbox_layer(0, c.SBOX) == 0x9999999999999999
    assert c.sbox_layer(c.sbox_layer(0x0123456789ABCDEF, c.SBOX), c.INV_SBOX) == 0x0123456789ABCDEF


# ------------------------------------------------------------------ runner
TESTS = [
    ("Part 1 | design data is valid (S-box, permutation)", test_design_data),
    ("Part 1 | invert()", test_invert),
    ("Part 1 | sbox_layer()", test_sbox_layer),
    ("Part 1 | perm_layer()", test_perm_layer),
    ("Part 1 | key_schedule()", test_key_schedule),
    ("Part 1 | encrypt_block() / decrypt_block()", test_encrypt_decrypt),
    ("Part 2 | ddt()", test_ddt),
    ("Part 2 | avalanche_by_round()", test_avalanche),
    ("Extra  | my own quick checks", test_my_own_checks),
]

if __name__ == "__main__":
    counts = {"PASS": 0, "FAIL": 0}
    for name, fn in TESTS:
        try:
            fn()
            status, note = "PASS", ""
        except AssertionError as e:
            status, note = "FAIL", f"\n        -> {e}"
        except Exception as e:  # e.g. a typo or missing name
            status, note = "FAIL", f"\n        -> {type(e).__name__}: {e}"
        counts[status] += 1
        print(f"  {status}  {name}{note}")
    print(f"\n{counts['PASS']} passed, {counts['FAIL']} failed")
