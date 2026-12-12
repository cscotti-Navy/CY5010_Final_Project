"""speed_test.py -- how fast is each cipher on the same message sizes?"""
import os
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import baseline
import my_cipher

SIZES = [1_000, 10_000, 100_000]   # message sizes in bytes
REPEATS = 3                        # run each test a few times and keep the fastest


def time_it(func, data):
    best = float("inf")
    for _ in range(REPEATS):
        start = time.perf_counter()
        func(data)
        best = min(best, time.perf_counter() - start)
    return best


def run_baseline(data):
    baseline.encrypt(data.decode("latin-1"))   # baseline works on text, one char at a time


def run_my_cipher(data):
    key = 0x0123456789ABCDEF
    for i in range(0, len(data), 8):            # 8 bytes = one 64-bit block
        block = int.from_bytes(data[i:i + 8].ljust(8, b"\0"), "big")
        my_cipher.encrypt_block(block, key)


def run_aes(data):
    key = bytes(16)
    nonce = bytes(16)
    enc = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    enc.update(data) + enc.finalize()


if __name__ == "__main__":
    print(f"{'size (bytes)':>12} {'baseline (s)':>14} {'my cipher (s)':>14} {'AES (s)':>12}")
    for size in SIZES:
        data = os.urandom(size)
        b = time_it(run_baseline, data)
        m = time_it(run_my_cipher, data)
        a = time_it(run_aes, data)
        print(f"{size:>12} {b:>14.5f} {m:>14.5f} {a:>12.6f}")
