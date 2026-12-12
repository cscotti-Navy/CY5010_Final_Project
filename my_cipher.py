"""
my_cipher.py -- my 64-bit block cipher, plus the two tests I use to measure it.

The design is a substitution-permutation network (SPN), the same basic idea used
by PRESENT and (in a bigger form) AES:

    the state is one 64-bit number, split into 16 "nibbles" of 4 bits each

    for each of the 10 rounds:
        1. XOR the round key into the state        (mixes in the key)
        2. S-box layer: swap every nibble          (confusion: hides the key/data link)
        3. Permutation layer: move every bit       (diffusion: spreads one change around)
    after the last round:
        XOR one final round key into the state     (so the last S-box/perm can't just be undone)

Decryption runs the same steps backwards, using the inverse S-box and inverse permutation.

The file also has the two measurements from my report:
    ddt()                 how predictable the S-box is (difference distribution table)
    avalanche_by_round()  how many output bits change when one input bit flips

This is an educational cipher. It has not been analyzed by experts and should not
be used to protect real data.

Run the checks with:  python3 test_my_cipher.py
"""
import random

# S-box: Kapalova, Algazy & Haumen (2023), Table 1.
# SBOX[x] is what the 4-bit value x becomes, e.g. 0x0 -> 0x9 and 0x1 -> 0x2.
# It's a lookup table of 16 entries, and every output appears exactly once,
# which is what makes it reversible.
SBOX = [
    0x9, 0x2, 0xA, 0x4, 0x0, 0x6, 0x7, 0xD, 0x5,
    0x1, 0x8, 0x3, 0xE, 0xF, 0xB, 0xC

]

# Bit permutation from PRESENT (Bogdanov et al., 2007). PERM[i] is where bit i moves.
# The formula sends the 4 bits of each nibble to 4 different nibbles, so after the
# next S-box layer one changed bit has turned into changes in several nibbles.
# Bit 63 stays where it is (the formula would give 0, which bit 0 already uses).
PERM = [(i * 16) % 63 if i < 63 else 63 for i in range(64)]



def invert(table):
    """Build the reverse lookup table: if table[i] == v, then inverse[v] == i.
    Used to undo the S-box and the permutation when decrypting."""
    size = len(table)
    inverse = [0] * size

    for i in range(size):
        inverse[table[i]] = i

    return inverse


INV_SBOX = invert(SBOX)   # undoes SBOX, needed for decryption


def sbox_layer(state, table):
    """Replace each of the 16 nibbles in the 64-bit state using the lookup table.
    Nibble i sits at bits 4*i to 4*i+3, so we shift it down, look it up,
    and shift the new value back into the same slot."""
    result = 0
    for i in range(16):
        nibble = (state >> (4 * i) & 0xF)    # pull nibble i out of state
        new_nibble = table[nibble]    # look it up in the table
        result = result | (new_nibble << (4 * i))   # put it back at slot i
    return result

def perm_layer(state, perm):
    """Move every bit of the state to a new position: bit i goes to perm[i].
    This doesn't change how many 1s there are, only where they are."""
    result = 0
    for i in range(64):
        bit = (state >> i) & 1    # pull bit i out of state
        if bit == 1:
            result = result | (bit << perm[i])   # put it back at slot perm[i]
    return result

MASK = (1<<64) - 1   # 64 one-bits; "& MASK" keeps a Python int at 64 bits
ROUNDS = 10

def key_schedule(key, rounds =ROUNDS):
    """Turn one 64-bit key into rounds+1 round keys (11 for 10 rounds).
    Round key i is the main key rotated left by 64-i bits (same as right by i),
    then XORed with i. Adding i makes sure every round key is different,
    even if the key is all zeros. This is a very simple schedule, much weaker
    than the ones real ciphers use."""
    round_keys = []
    for i in range(rounds + 1):
        k = 64 - i
        rotated = ((key << k) | (key >> (64 - k))) & MASK   # rotate, keep 64 bits
        round_keys.append(rotated^i)

    return round_keys

def encrypt_block(block, key, rounds = ROUNDS):
    """Encrypt one 64-bit block (an int) with a 64-bit key.
    rounds can be lowered to see how the cipher behaves with fewer rounds
    (the avalanche test uses this)."""
    round_keys = key_schedule(key, rounds)
    state = block
    for i in range(rounds):
        state ^= round_keys[i]                 # 1. mix in this round's key
        state = sbox_layer(state, SBOX)        # 2. substitute every nibble
        state = perm_layer(state, PERM)        # 3. shuffle the bits

    state ^= round_keys[rounds]                # final key mix
    return state



def decrypt_block(block, key, rounds = ROUNDS):
    """Undo encrypt_block: same round keys, used in reverse order, and each
    step replaced by its inverse (XOR undoes itself)."""
    round_keys = key_schedule(key, rounds)
    state = block
    state ^= round_keys[rounds] #undo the final key mix

    for i in range(rounds-1, -1, -1):          # go through the rounds backwards
        state = perm_layer(state, invert(PERM)) #undo perm
        state = sbox_layer(state, INV_SBOX) #undo sbox
        state ^= round_keys[i] #undo XOR

    return state


def ddt(sbox):
    """Difference distribution table of a 4-bit S-box.
    table[dx][dy] counts, out of 16 inputs x, how often changing the input by dx
    (x vs x XOR dx) changes the output by dy. A big number means an attacker can
    predict output changes from input changes (differential cryptanalysis).
    For this S-box the largest entry (ignoring dx = 0) is 4, so the best guess
    through one S-box is right 4/16 = 25% of the time."""
    table = [[0 for _ in range(16)]for _ in range(16)]
    for i in range (16):
        for j in range(16):
            dy = sbox[i] ^ sbox[i ^ j]   # output difference for input difference j
            table[j][dy] += 1
    return table


def avalanche_by_round(key, max_rounds = ROUNDS, trials = 1000):
    """Avalanche test: for 1, 2, ..., max_rounds rounds, encrypt a random block and
    the same block with one random bit flipped, and count how many of the 64
    output bits differ. Returns the average over `trials` tries for each round count.
    A good cipher gets close to 32 (half the bits), meaning one small change in
    the input looks like a completely new random output."""
    results = []
    for r in range(1,max_rounds + 1):
        count = 0
        for _ in range(trials):
            block = random.getrandbits(64)
            pos = random.randint(0, 63)
            flipped = block ^ (1 << pos)              # same block, one bit flipped
            diff = encrypt_block(block, key, r) ^ encrypt_block(flipped, key, r)
            count += bin(diff).count('1')  # Count the number of 1s in the difference
        results.append(count / trials)  # Append the average number of 1s

    return results
