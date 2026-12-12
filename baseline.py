"""
baseline.py -- the ASCII cipher from Ibrahim et al. (2023), plus three attacks on it.

How the paper's cipher works (their Eq. 5), one character at a time:

    new_value = ascii(char) + K1 + (K2 - L) + K3

  K1, K2 : numbers derived once from two key texts (196 and 66 in the paper's example)
  L      : length of the key text (10 in the paper's example)
  K3     : the digit sum of the character's OWN ascii code (e.g. 'A' = 97 -> 9 + 7 = 16)

Because every term depends only on the character itself, a given letter always
produces the same output number. That is a simple substitution cipher.
"""
from collections import Counter

K1, K2, L = 196, 66, 10          # the paper's worked example (Table 5)
OFFSET = K1 + (K2 - L)           # everything in the formula that isn't the character


def digit_sum(n):
    # K3 in the paper: add up the decimal digits, e.g. 97 -> 9 + 7 = 16
    return sum(int(d) for d in str(n))


def encrypt(text, offset=OFFSET):
    # Each character is encrypted on its own: ascii code + one fixed offset + its digit sum.
    # So the output is a list of numbers, and the same letter always gives the same number.
    return [ord(c) + offset + digit_sum(ord(c)) for c in text]


def candidates(value, offset):
    """All printable characters that would encrypt to `value` under this offset."""
    return [chr(a) for a in range(32, 127) if a + offset + digit_sum(a) == value]


# Rough English letter frequencies (percent), used to score guesses.
FREQ = {' ': 18.0, 'e': 10.2, 't': 7.5, 'a': 6.5, 'o': 6.2, 'i': 5.7, 'n': 5.7,
        's': 5.3, 'h': 5.0, 'r': 4.9, 'd': 3.5, 'l': 3.3, 'c': 2.3, 'u': 2.3,
        'm': 2.0, 'w': 1.9, 'f': 1.8, 'g': 1.6, 'y': 1.6, 'p': 1.5, 'b': 1.2,
        'v': 0.8, 'k': 0.6, 'j': 0.1, 'x': 0.1, 'q': 0.1, 'z': 0.1}
# Letters from most to least common, e.g. ' etaoin...'
ENGLISH_ORDER = "".join(sorted(FREQ, key=FREQ.get, reverse=True))


def accuracy(guess, truth):
    # Fraction of positions where the recovered character is the right one.
    return sum(g == t for g, t in zip(guess, truth)) / len(truth)


#  attack 1
def frequency_attack(cipher):
    """Ciphertext only, and we don't even use the algorithm.
    Rank the symbols by how often they appear and match them to English letter ranks."""
    ranked = [v for v, _ in Counter(cipher).most_common()]
    mapping = {v: (ENGLISH_ORDER[i] if i < len(ENGLISH_ORDER) else "?")
               for i, v in enumerate(ranked)}
    return "".join(mapping[v] for v in cipher)


#  attack 2
def known_plaintext_attack(cipher, known_plain_char, position):
    """If we know ONE plaintext character and where it sits, we recover the offset
    (all three 'keys' combined) and can decrypt everything."""
    a = ord(known_plain_char)
    offset = cipher[position] - a - digit_sum(a)
    return offset, decrypt_with_offset(cipher, offset)


def decrypt_with_offset(cipher, offset):
    # Once the offset is known, each number maps back to the character(s) that produce it.
    # Some numbers have two candidates (e.g. 'a' and 'j' both give 365 with the paper's keys),
    # so we pick the more common English letter.
    out = []
    for v in cipher:
        options = candidates(v, offset)
        out.append(max(options, key=lambda c: FREQ.get(c, -2)) if options else "?")
    return "".join(out)


#  attack 3
def brute_force_attack(cipher):
    """Ciphertext only, knowing the algorithm. The three keys collapse into ONE
    number (the offset), so just try every offset and keep the most English-looking."""
    def score(text):
        return sum(FREQ.get(c, -2) for c in text)
    best = max(range(-500, 1500), key=lambda o: score(decrypt_with_offset(cipher, o)))
    return best, decrypt_with_offset(cipher, best)


if __name__ == "__main__":
    # 1. Reproduce the paper's Table 5
    # Note: the paper labels the rows S, A, K, A, R, Y, A, but the ASCII codes it
    # uses (83, 97, 107, 97, 114, 121, 97) are for "Sakarya": capital S, then lowercase.
    print("Table 5 check, 'Sakarya':", encrypt("Sakarya"))
    print("  paper says:            [346, 365, 367, 365, 372, 377, 365]\n")

    # 2. Can decryption even be unambiguous? Look for different characters that collide.
    seen = {}
    for a in range(32, 127):
        seen.setdefault(a + digit_sum(a), []).append(chr(a))
    clashes = {k: v for k, v in seen.items() if len(v) > 1}
    print(f"Characters that encrypt to the same value: {clashes if clashes else 'none'}\n")

    # 3. Attack a paragraph of English
    plain = ("a cipher is a method for hiding the meaning of a message so that only the "
             "people who hold the key can read it a good cipher should change the output "
             "a lot when the input changes only a little and it should never turn the same "
             "letter into the same symbol every time because patterns in the output give an "
             "attacker something to count when the attacker can count symbols in a long "
             "message the most common symbol is probably the most common letter and from "
             "there the rest of the message falls apart one letter at a time this is the "
             "oldest trick in the book and it still works on any scheme that treats each "
             "letter on its own")
    cipher = encrypt(plain)
    print(f"Plaintext length: {len(plain)} characters, "
          f"{len(set(cipher))} distinct ciphertext symbols\n")

    guess = frequency_attack(cipher)
    print(f"Attack 1, frequency analysis (no key, no algorithm): "
          f"{accuracy(guess, plain):.0%} of characters correct")
    print("  ", guess[:70], "\n")

    offset, guess = known_plaintext_attack(cipher, plain[0], 0)
    print(f"Attack 2, known plaintext (one known character): offset = {offset} "
          f"(true offset = {OFFSET}), {accuracy(guess, plain):.0%} correct")
    print("  ", guess[:70], "\n")

    offset, guess = brute_force_attack(cipher)
    print(f"Attack 3, brute force over the offset (ciphertext only): offset = {offset}, "
          f"{accuracy(guess, plain):.0%} correct")
    print("  ", guess[:70])