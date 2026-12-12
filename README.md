# CY5010 Final Project: Breaking a Weak Cipher and Building a Better One

This project has two halves:

1. **Breaking a published cipher.** Ibrahim et al. (2023) proposed an ASCII-based encryption algorithm for database security. `baseline.py` reimplements it, checks it against the paper's own worked example, and then breaks it three ways.
2. **Building and measuring my own cipher.** `my_cipher.py` is a small 64-bit block cipher built as a substitution-permutation network (SPN). It uses the S-box from Kapalova et al. (2023) and the bit permutation from PRESENT (Bogdanov et al., 2007). I test that it decrypts correctly, measure its S-box with a difference distribution table (DDT), measure its avalanche effect round by round, and compare its speed with the baseline and AES.

My cipher is for learning only. Experts have not analyzed it, so it should not be used to protect real data.

Everything runs with plain Python 3. The only package needed is `cryptography`, and only for the AES reference in the speed test. Both ciphers are my own code.

## Files

| File | What it does |
|---|---|
| `baseline.py` | The Ibrahim et al. (2023) cipher plus three attacks on it: frequency analysis, known plaintext, brute force |
| `my_cipher.py` | My cipher: S-box layer, permutation layer, key schedule, encrypt/decrypt, plus `ddt()` and `avalanche_by_round()` |
| `test_my_cipher.py` | 9 checks on my cipher: valid design data, each layer, that decrypt undoes encrypt on 100 random blocks, that the DDT matches Kapalova Table 8, avalanche, and my own quick checks |
| `speed_test.py` | Times the baseline, my cipher, and AES on the same 1 KB, 10 KB and 100 KB of random data |
| `requirements.txt` | Python packages needed (only `cryptography`) |

## Setup (macOS)

Tested on a MacBook Air with Python 3.14 (Anaconda). Any Python 3.9 or newer should work.

1. Open Terminal and check that Python 3 is installed:
   ```bash
   python3 --version
   ```
   If that fails, install Python from https://www.python.org/downloads/macos/ or run `brew install python`.
2. Go into the project folder (after unzipping it or cloning the repo):
   ```bash
   cd CY5010_Final_Project
   ```
3. Make a virtual environment and install the one package:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
   The virtual environment is optional. Without it, `pip3 install cryptography` is enough.

## Running

Run each script from inside the project folder.

### 1. Break the baseline cipher (about 1 second)
```bash
python3 baseline.py
```
What it prints:
- **Table 5 check:** encrypting `"Sakarya"` gives `[346, 365, 367, 365, 372, 377, 365]`, the same as the paper.
- **Collisions:** pairs of characters that always encrypt to the same number, for example `a` and `j`, which both become 365 with the paper's keys. Decryption can't always tell them apart.
- **Attack 1, frequency analysis:** about **41%** of characters recovered with no key and without even using the algorithm.
- **Attack 2, known plaintext:** knowing one character recovers the offset (252) and about **96%** of the text.
- **Attack 3, brute force:** trying every offset finds 252 and about **96%** of the text.

The attacks work because the paper's three keys collapse into one fixed number, and each character is encrypted on its own. The same letter always becomes the same number, which makes it a simple substitution cipher.

### 2. Test my cipher (about 5 seconds)
```bash
python3 test_my_cipher.py
```
Expected: 9 lines saying `PASS`, a line with the average avalanche for rounds 1 to 10 (starting near 2 and ending near 32), and `9 passed, 0 failed`. The avalanche numbers change a little each run because the test uses random blocks.

### 3. Speed comparison (under 10 seconds)
```bash
python3 speed_test.py
```
Expected: a table of times in seconds for each message size. These are the results on my Mac:

| Size (bytes) | Baseline (s) | My cipher (s) | AES (s) |
|---|---|---|---|
| 1,000 | 0.00034 | 0.00946 | 0.000011 |
| 10,000 | 0.00332 | 0.09418 | 0.000010 |
| 100,000 | 0.03612 | 0.95415 | 0.000018 |

Times differ by machine, but the order should be the same. AES is far faster because the `cryptography` package runs compiled C code (OpenSSL), and most CPUs have built-in AES instructions. My cipher is pure Python and moves one bit at a time.

## How my cipher works

- **Block and key:** 64-bit block, 64-bit key, 10 rounds.
- **Each round:** XOR the round key, replace each of the 16 nibbles using the S-box, then move every bit with the PRESENT permutation.
- **After the last round:** XOR one more round key.
- **Key schedule:** round key *i* is the main key rotated by *i* bits, XORed with *i*.
- **Decryption:** the same steps in reverse, with the inverse S-box and inverse permutation.

## Scope note

My proposal included CTR mode and padding, so the cipher could encrypt messages of any length. I cut them to keep the project's scope manageable. The speed test pads the last block with zeros only for timing. That is not a secure padding scheme.

## Troubleshooting

- **`ModuleNotFoundError: No module named 'cryptography'`:** run `pip install -r requirements.txt`, with the virtual environment active if you made one.
- **`ModuleNotFoundError: No module named 'baseline'` or `'my_cipher'`:** run the scripts from inside the project folder, and check that the file names are lowercase.

## References

- Ibrahim, S., Zengin, A., Hızal, S., Suaib Akhter, A. F. M., & Altunkaya, C. (2023). A Novel Data Encryption Algorithm to Ensure Database Security. *Acta Infologica*, 7(1), 1–16. https://doi.org/10.26650/acin.1134979
- Kapalova, N., Algazy, K., & Haumen, A. (2023). Development of a New Lightweight Encryption Algorithm. *Eastern-European Journal of Enterprise Technologies*, 3(9(123)), 6–19. https://doi.org/10.15587/1729-4061.2023.280055
- Bogdanov, A., Knudsen, L. R., Leander, G., Paar, C., Poschmann, A., Robshaw, M. J. B., Seurin, Y., & Vikkelsoe, C. (2007). PRESENT: An Ultra-Lightweight Block Cipher. *CHES 2007*, LNCS 4727, 450–466. https://doi.org/10.1007/978-3-540-74735-2_31
