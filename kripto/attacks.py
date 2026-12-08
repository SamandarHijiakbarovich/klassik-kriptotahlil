"""Kriptotahlil algoritmlari: Sezar va affin shifrlarini to'liq tanlash + chastota tahlili,
Vijiner shifrini Kasiski usuli, Fridman moslik indeksi va ustunlar chastota tahlili orqali buzish."""
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .stats import ALPHABET, M, only_letters, chi_squared, index_of_coincidence, friedman_key_length, IC_ENGLISH
from .ciphers import caesar_decrypt, affine_decrypt, vigenere_decrypt, VALID_A


@dataclass
class Candidate:
    key: str
    score: float          # xi-kvadrat (kichigi yaxshi)
    plaintext: str


# ================================================================ Sezar
def break_caesar(ciphertext: str, top: int = 5):
    """26 ta kalitning barchasini sinab, natijalarni xi-kvadrat bo'yicha tartiblaydi."""
    res = []
    for k in range(M):
        p = caesar_decrypt(ciphertext, k)
        res.append(Candidate(str(k), chi_squared(p), p))
    res.sort(key=lambda c: c.score)
    return res[:top]


# ================================================================ affin
def break_affine(ciphertext: str, top: int = 5):
    """12 * 26 = 312 ta (a, b) juftligini sinaydi."""
    res = []
    for a in VALID_A:
        for b in range(M):
            p = affine_decrypt(ciphertext, a, b)
            res.append(Candidate(f"a={a}, b={b}", chi_squared(p), p))
    res.sort(key=lambda c: c.score)
    return res[:top]


# ================================================================ Vijiner
def kasiski(ciphertext: str, min_len: int = 3, max_len: int = 5, max_factor: int = 20):
    """Takrorlanuvchi n-grammalar orasidagi masofalarni topadi va ularning bo'luvchilarini sanaydi.
    Qaytaradi: (masofalar ro'yxati, {bo'luvchi: soni})"""
    s = only_letters(ciphertext)
    distances = []
    for n in range(min_len, max_len + 1):
        pos = defaultdict(list)
        for i in range(len(s) - n + 1):
            pos[s[i:i + n]].append(i)
        for gram, p in pos.items():
            if len(p) > 1:
                distances += [(gram, p[j + 1] - p[j]) for j in range(len(p) - 1)]
    factors = Counter()
    for _, d in distances:
        for f in range(2, max_factor + 1):
            if d % f == 0:
                factors[f] += 1
    return distances, factors


def columns(text: str, L: int):
    s = only_letters(text)
    return [s[i::L] for i in range(L)]


def avg_column_ic(text: str, L: int) -> float:
    cols = columns(text, L)
    return sum(index_of_coincidence(c) for c in cols) / L


def guess_key_length(ciphertext: str, max_len: int = 16):
    """Kalit uzunligini ustunlarning o'rtacha IC si bo'yicha tanlaydi.
    Eng katta IC ning 90 % idan oshgan eng kichik L olinadi (L ning karralilarini chetlash uchun)."""
    table = [(L, avg_column_ic(ciphertext, L)) for L in range(1, max_len + 1)]
    best = max(ic for _, ic in table)
    for L, ic in table:
        if ic >= 0.9 * best and ic > (IC_ENGLISH + 1 / M) / 2:
            return L, table
    return max(table, key=lambda t: t[1])[0], table


def recover_key(ciphertext: str, L: int) -> str:
    """Har bir ustun alohida Sezar shifri: siljish xi-kvadrat minimumi bo'yicha topiladi."""
    key = ""
    for col in columns(ciphertext, L):
        k = min(range(M), key=lambda k: chi_squared(caesar_decrypt(col, k)))
        key += ALPHABET[k]
    return key


@dataclass
class VigenereReport:
    friedman: float
    kasiski_top: list
    ic_table: list
    key_length: int
    key: str
    plaintext: str
    score: float
    distances: list = field(default_factory=list)


def break_vigenere(ciphertext: str, max_len: int = 16) -> VigenereReport:
    distances, factors = kasiski(ciphertext)
    L, table = guess_key_length(ciphertext, max_len)
    key = recover_key(ciphertext, L)
    p = vigenere_decrypt(ciphertext, key)
    return VigenereReport(friedman_key_length(ciphertext), factors.most_common(6), table, L, key, p,
                          chi_squared(p), distances)


# ================================================================ avtomatik
def auto_break(ciphertext: str):
    """Shifr turini IC orqali aniqlab, mos hujumni tanlaydi."""
    ic = index_of_coincidence(ciphertext)
    if ic >= 0.058:
        c1, c2 = break_caesar(ciphertext, 1)[0], break_affine(ciphertext, 1)[0]
        if c1.score <= c2.score * 1.0001:
            return "Sezar", c1.key, c1.plaintext, c1.score
        return "affin", c2.key, c2.plaintext, c2.score
    r = break_vigenere(ciphertext)
    return "Vijiner", r.key, r.plaintext, r.score
