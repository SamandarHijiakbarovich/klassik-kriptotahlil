"""Klassik shifrlar: Sezar, affin, Vijiner.
Faqat lotin harflari shifrlanadi; registr, bo'sh joy va tinish belgilari saqlanadi."""
from .stats import ALPHABET, M


def _shift_char(ch: str, func) -> str:
    if "A" <= ch <= "Z":
        return ALPHABET[func(ord(ch) - 65) % M]
    if "a" <= ch <= "z":
        return ALPHABET[func(ord(ch) - 97) % M].lower()
    return ch


# ---------------------------------------------------------------- Sezar
def caesar_encrypt(text: str, k: int) -> str:
    """E(x) = (x + k) mod 26"""
    return "".join(_shift_char(ch, lambda x: x + k) for ch in text)


def caesar_decrypt(text: str, k: int) -> str:
    """D(y) = (y - k) mod 26"""
    return caesar_encrypt(text, -k)


# ---------------------------------------------------------------- affin
def egcd(a: int, b: int):
    """Kengaytirilgan Evklid algoritmi: (g, x, y), a*x + b*y = g."""
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y


def mod_inverse(a: int, m: int = M) -> int:
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"a = {a} uchun mod {m} bo'yicha teskari element mavjud emas (EKUB(a, m) = {g})")
    return x % m


VALID_A = [a for a in range(1, M) if egcd(a, M)[0] == 1]  # 12 ta qiymat


def affine_encrypt(text: str, a: int, b: int) -> str:
    """E(x) = (a*x + b) mod 26,  EKUB(a, 26) = 1"""
    mod_inverse(a)
    return "".join(_shift_char(ch, lambda x: a * x + b) for ch in text)


def affine_decrypt(text: str, a: int, b: int) -> str:
    """D(y) = a^(-1) * (y - b) mod 26"""
    inv = mod_inverse(a)
    return "".join(_shift_char(ch, lambda y: inv * (y - b)) for ch in text)


# ---------------------------------------------------------------- Vijiner
def _key_shifts(key: str):
    shifts = [ord(c) - 65 for c in key.upper() if c in ALPHABET]
    if not shifts:
        raise ValueError("Kalit kamida bitta lotin harfidan iborat bo'lishi kerak")
    return shifts


def _vigenere(text: str, key: str, sign: int) -> str:
    shifts, out, j = _key_shifts(key), [], 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            k = shifts[j % len(shifts)]
            out.append(_shift_char(ch, lambda x: x + sign * k))
            j += 1  # kalit faqat harflarda siljiydi
        else:
            out.append(ch)
    return "".join(out)


def vigenere_encrypt(text: str, key: str) -> str:
    """C_i = (P_i + K_(i mod L)) mod 26"""
    return _vigenere(text, key, +1)


def vigenere_decrypt(text: str, key: str) -> str:
    """P_i = (C_i - K_(i mod L)) mod 26"""
    return _vigenere(text, key, -1)
