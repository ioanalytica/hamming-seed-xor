#!/usr/bin/env python3

import os
import sys
import qrcode
import typer
from typing import List, Tuple
from mnemonic import Mnemonic
from PIL import Image
from pyzbar.pyzbar import decode
app = typer.Typer()

X = 'useless theme rescue solve stable idea render cotton run round fiscal push correct fish frown miss endless floor nasty wild squirrel long process vacant'
A = 'attend fork high hybrid major end enact panic calm spot zero animal excuse one habit cannon dance piano consider neutral turkey trick grit monkey'
B = 'indoor plate cabbage syrup trend reopen three ignore buzz odor rather gesture shove protect second cheese uncle track gold net example relief lock galaxy'
C = 'mirror bubble seek girl sad moon bunker text liquid wasp bounce short review giant water merit mystery brief subway win jazz ten exact company'
D = 'mirr bubb seek girl sad moon bunk text liqu wasp boun short revi giant wate meri myst brief subw win jazz ten exac comp'

def _left_rotate_4(byte_array):
    """
    Left-rotate each byte in the array by 4 bits.
    Example: 0b10110000 -> 0b00001011
    """
    return [((b << 4) & 0xF0) | ((b >> 4) & 0x0F) for b in byte_array]

def hamming_distance(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count('1') for x, y in zip(a, b))


def generate_random_with_min_hamming(reference: bytes, min_distance: int) -> bytes:
    while True:
        candidate = os.urandom(len(reference))
        hd = hamming_distance(candidate, reference)
        if hd >= min_distance:
            return candidate

def generate_random_with_max_hamming(reference: bytes) -> bytes:
    max_hd = 0
    length = len(reference)

    for i in range(100000):
        candidate = os.urandom(length)
        hd = hamming_distance(candidate, reference)
        if hd > max_hd:
            max_hd = hd
            result = candidate

    print(f"Hamming distance: {max_hd}")
    return candidate

def split_mnemonic(words: str):
    """
    Splits a 256-bit seed (represented as a BIP39 mnemonic) into two
    128-bit halves (each represented as a list of 16 uint8s).
    """
    mnemo = Mnemonic("english")
    entropy_hex = mnemo.to_entropy(words).hex()

    # convert hex string to list of uint8s
    entropy = [int(entropy_hex[i:i+2], 16) for i in range(0, len(entropy_hex), 2)]

    half = (len(entropy) + 1) // 2

    half1 = entropy[:half]
    half2 = entropy[-half:]

    rotated_half2 = _left_rotate_4(half2)

    return half1, rotated_half2

def xor_lists(*lists: list[list[int]]) -> list[int]:
    """
    Applies XOR elementwise to lists of integers of equal length.

    Example:
    xor_lists([1, 4, 1, 5, 9, 2, 6, 5], [3, 5, 8, 9, 7, 9, 3, 2])
    returns [2, 1, 9, 12, 14, 11, 5, 7]
    """

    if any(len(lst) != len(lists[0]) for lst in lists):
        raise ValueError("list lengths are not the same")

    result = lists[0][:]  # clone first list

    for other in lists[1:]:
        for i in range(len(other)):
            result[i] ^= other[i]

    return result

def combine_halves(half1: list[int], half2: list[int]) -> str:
    """
    Reverses the split_mnemonic process:
    - Right-rotates second half by 4 bits (inverse of _left_rotate_4)
    - Concatenates both halves
    - Converts to hex
    - Encodes to BIP39 mnemonic
    """
    def right_rotate_4(byte_array):
        return [((b >> 4) & 0x0F) | ((b << 4) & 0xF0) for b in byte_array]

    from mnemonic import Mnemonic
    mnemo = Mnemonic("english")

    unrotated_half2 = right_rotate_4(half2)
    full = half1 + unrotated_half2
    hex_entropy = ''.join(f'{b:02x}' for b in full)
    return mnemo.to_mnemonic(bytes.fromhex(hex_entropy))

def create_random_seed(seed_phrase: str, useDistance: bool) -> List[str]:
    mnemo = Mnemonic("english")
    if not mnemo.check(seed_phrase):
        raise ValueError("Invalid BIP39 seed phrase")

    entropy = mnemo.to_entropy(seed_phrase)
    assert len(entropy) in (16, 24, 32), "Seed must be a 12-, 18-, or 24-word BIP39 phrase"

    if useDistance:
        # share2 = generate_random_with_min_hamming(entropy, 164)
        share2 = generate_random_with_max_hamming(entropy)
    else:
        share2 = os.urandom(len(entropy))

    return mnemo.to_mnemonic(share2)

def hamming_backup(X: str, A: str) -> tuple[str, str]:
    """
    Creates or recovers a Hamming backup using seed mnemonics.

    Input:
        X – original or partial seed
        A – random or partial seed

    Output:
        Tuple of two mnemonics (B, C) such that {A, B, C} reconstruct X.
        If X and A are already two parts, the output includes the third
        part and the original.
    """
    x1, x2 = split_mnemonic(X)
    a1, a2 = split_mnemonic(A)

    b1 = xor_lists(a1, a2, x2)
    b2 = xor_lists(a2, b1, x1)
    c1 = xor_lists(b1, b2, x2)
    c2 = xor_lists(b2, c1, x1)

    B = combine_halves(b1, b2)
    C = combine_halves(c1, c2)

    return B, C

def createShares(mnemonic: str, use_distance: bool = False) -> Tuple[str, str, str]:
    """
    Splits a 12/24-word BIP39 mnemonic into 3-part Hamming backup.

    Args:
        mnemonic: A 12/24-word BIP39 mnemonic (original seed)
        use_random: Whether to generate the first share randomly or deterministically

    Returns:
        Tuple of three 12/24-word mnemonics (share1, share2, share3)
    """
    mnemo   = Mnemonic("english")
    entropy = mnemo.to_entropy(mnemonic)
    assert len(entropy) in (16, 32), "Seed must be a 12-, or 24-word BIP39 phrase"

    share1 = create_random_seed(mnemonic, use_distance)
    share2, share3 = hamming_backup(mnemonic, share1)

    return share1, share2, share3

def combineShares(share1: str = None, share2: str = None, share3: str = None) -> str:
    # Exactly one of the three shares must be None
    none_count = sum(1 for share in [share1, share2, share3] if share is None)
    if none_count != 1:
        raise ValueError("Exactly one of the three shares must be None")

    # Determine which shares we have and use the appropriate hamming_backup call
    if share1 is None:
        # We have B and C, need to find X (and A)
        # From test: hamming_backup(B, C) == (X, A)
        result = hamming_backup(share2, share3)
        return result[0]  # X is the first element

    elif share2 is None:
        # We have A and C, need to find X (and B)
        # From test: hamming_backup(A, C) == (B, X)
        result = hamming_backup(share1, share3)
        return result[1]  # X is the second element

    elif share3 is None:
        # We have A and B, need to find X (and C)
        # From test: hamming_backup(A, B) == (X, C)
        result = hamming_backup(share1, share2)
        return result[0]  # X is the first element

    raise ValueError("Original seed could not be identified uniquely.")

# QR code support

def qr_for_mnemonic(mnemonic: str, filename: str = None):
    qr = qrcode.QRCode(border=2)
    qr.add_data(mnemonic)
    qr.make(fit=True)

    if filename:
        img = qr.make_image(fill_color="black", back_color="white")
        img.save(filename)
        verify_qr_file(filename, mnemonic)
    else:
        qr.print_ascii(invert=True)

def decode_qr_image(filename: str) -> str:
    img = Image.open(filename)
    result = decode(img)
    if not result:
        raise ValueError(f"No QR code found in {filename}")
    return result[0].data.decode('utf-8')

def verify_qr_file(filename: str, expected_text: str):
    decoded = decode_qr_image(filename)

    if decoded.strip() != expected_text.strip():
        raise ValueError(f"Mismatch in {filename}:\nDecoded: {decoded}\nExpected: {expected_text}")
    print(f"✓ Verified QR in {filename}")

def runInitTests():
    print("\nRunning init tests …")
    assert combineShares(share1=A, share2=B) == X, "Test AB failed!"
    assert combineShares(share1=A, share3=C) == X, "Test AC failed!"
    assert combineShares(share2=B, share3=C) == X, "Test BC failed!"
    print("✓ Init tests passed: all good.\n")

# abbreviated BIP39 support

BIP39_WORDS = Mnemonic("english").wordlist

def expand_bip39_abbreviations(abbreviations):
    expanded_words = []

    for abbrev in abbreviations:
        expanded_words.append(match_bip39_word(abbrev))

    return expanded_words

def match_bip39_word(abbr):
    matches = [word for word in BIP39_WORDS if word.startswith(abbr)]
    if len(matches) == 1:
        return matches[0]
    elif len(matches) == 0:
        raise ValueError(f"No BIP39 word starts with '{abbr}'")
    else:
        raise ValueError(f"Abbreviation '{abbr}' is ambiguous ({matches})")

def input_bip39_seed(num_words=12):
    assert num_words in (12, 24)
    seed_words = []
    wordcount = num_words
    prompt_str = f"Enter your {wordcount}-word BIP39 seed phrase. You can:\n" \
                 f"- Enter one word (or abbreviation) per line when prompted (e.g., 01: word)\n" \
                 f"- Or paste all {wordcount} words (abbreviations allowed) in the first line.\n"

    print(prompt_str)
    while True:
        input_lines = []
        for idx in range(wordcount):
            line = input(f"{idx+1:02d}: ").strip()
            if not line:
                continue
            try:
                line = decode_qr_image(line)
            except Exception as e:
                # not an image
                pass

            words = line.split()

            # If user pastes all words at once in first line, accept and break
            if len(words) == wordcount and idx == 0:
                input_lines = words
                break
            input_lines.append(line)
        # If pasted all at once
        if len(input_lines) == wordcount:
            input_words = input_lines
        else:
            input_words = input_lines
        # If user didn't paste, keep asking until we have all words
        if len(input_words) != wordcount:
            print(f"Expected {wordcount} words, got {len(input_words)}. Try again.")
            continue
        # Expand abbreviations
        result = []
        try:
            for w in input_words:
                w = w.strip().lower()
                if w in BIP39_WORDS:
                    result.append(w)
                else:
                    result.append(match_bip39_word(w))
        except ValueError as e:
            print(f"Error: {e}")
            print("Try again.")
            continue
        # Final check: all must be in wordlist
        if all(w in BIP39_WORDS for w in result) and Mnemonic("english").check(" ".join(result).strip()):
            return result
        else:
            print("Invalid seed phrase. Try again.")

def print_bip39_seed(seed_words):
    """
    Prints the seed words as 01: word, 02: word, ...
    """
    for idx, word in enumerate(seed_words, 1):
        print(f"{idx:02d}: {word}")

def forward():
    if input("Do you want to continue? (y/n) ").strip() not in ["y", "Y"]:
       sys.exit(1)

@app.command()
def split():

    runInitTests()

    length = int(input("Enter the number of words (12 or 24) in your seed phrase: ").strip())
    assert length in (12,24), "Invalid number of words, must be 12 or 24!"

    mnemo = Mnemonic("english")
    seed = " ".join(input_bip39_seed(length)).strip()
    if not mnemo.check(seed):
        print("✗ Invalid seed phrase", file=sys.stderr)
        sys.exit(1)

    print("\nPlease double check the seed carefully:\n")
    print_bip39_seed(seed.split())
    forward()

    shares = createShares(seed, True)

    print("\nGenerated 3 shares:\n")
    for i, sh in enumerate(shares, 1):
        print(f"\n\nShare {i}: {sh}")
        qr_for_mnemonic(sh)
        qr_for_mnemonic(sh, f"qr-share-{i}.png")

    print("\nReconstruct test from Share 1 & 2:")
    recovered = combineShares(share1=shares[0], share2=shares[1])
    assert recovered == seed, "Reconstruction failed!"
    print("✓ Assertion passed: all good.")

    print("\nReconstruct test from Share 1 & 3:")
    recovered = combineShares(share1=shares[0], share3=shares[2])
    assert recovered == seed, "Reconstruction failed!"
    print("✓ Assertion passed: all good.")

    print("\nReconstruct test from Share 2 & 3:")
    recovered = combineShares(share2=shares[1], share3=shares[2])
    assert recovered == seed, "Reconstruction failed!"
    print("✓ Assertion passed: all good.")

@app.command()
def combine():
    runInitTests()

    mnemo = Mnemonic("english")
    length = int(input("Enter the number of words (12 or 24) in your seed phrase: ").strip())
    assert length in (12,24), "Invalid number of words, must be 12 or 24!"

    share  = ""

    id1 = int(input("Enter the ordinal number of the first share (1,2,3): ").strip())
    assert id1 in (1,2,3), "Invalid share number, must be 1, 2 or 3!"
    print("\nEnter your first share's seed:\n")
    s1 = " ".join(input_bip39_seed(length)).strip()
    if not mnemo.check(s1):
        print("✗ Invalid seed phrase", file=sys.stderr)
        sys.exit(1)
    else:
        print(f"\nShare {id1}: \n")
        print_bip39_seed(s1.split())

    id2 = int(input("\nEnter the ordinal number of the first share (1,2,3): ").strip())
    assert id2 in (1,2,3), "Invalid share number, must be 1, 2 or 3!"
    print("\nEnter your second share's seed:\n")
    s2 = " ".join(input_bip39_seed(length)).strip()
    if not mnemo.check(s2):
        print("✗ Invalid seed phrase", file=sys.stderr)
        sys.exit(1)
    else:
        print(f"\nShare {id2}: \n")
        print_bip39_seed(s2.split())

    assert id1 != id2, "Invalid share numbers must not be equal!"
    assert s1  != s2,  "Invalid share phrases, must not be equal!"

    share1 = share2 = share3 = None
    if   id1 == 1: share1 = s1
    elif id1 == 2: share2 = s1
    elif id1 == 3: share3 = s1

    if   id2 == 1: share1 = s2
    elif id2 == 2: share2 = s2
    elif id2 == 3: share3 = s2

    recovered = combineShares(share1=share1, share2=share2, share3=share3)

    print(f"\nRecovered seed: \n")
    i = 1
    for s in recovered.split():
        print(f"{i:02d}: {s}")
        i += 1

    print("\nRecovered seed QR:\n")
    qr_for_mnemonic(recovered)

if __name__ == "__main__":
    app()
