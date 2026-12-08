"""Statistik tahlil: harflar chastotasi, xi-kvadrat mezoni, moslik indeksi (IC)."""
from collections import Counter

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
M = len(ALPHABET)  # alifbo quvvati, m = 26

# Ingliz tilidagi harflarning nisbiy chastotalari, % (R. Lewand, 2000)
EN_FREQ = {
    "A": 8.167, "B": 1.492, "C": 2.782, "D": 4.253, "E": 12.702, "F": 2.228, "G": 2.015,
    "H": 6.094, "I": 6.966, "J": 0.153, "K": 0.772, "L": 4.025, "M": 2.406, "N": 6.749,
    "O": 7.507, "P": 1.929, "Q": 0.095, "R": 5.987, "S": 6.327, "T": 9.056, "U": 2.758,
    "V": 0.978, "W": 2.360, "X": 0.150, "Y": 1.974, "Z": 0.074,
}
IC_ENGLISH = 0.0667   # ingliz matni uchun kutilgan moslik indeksi
IC_RANDOM = 1 / M     # tasodifiy matn uchun, ~0.0385


def only_letters(text: str) -> str:
    """Matndan faqat lotin harflarini katta registrda qoldiradi."""
    return "".join(ch for ch in text.upper() if ch in ALPHABET)


def frequencies(text: str) -> dict:
    """Har bir harfning soni (0 bo'lsa ham) -> {harf: son}."""
    c = Counter(only_letters(text))
    return {ch: c.get(ch, 0) for ch in ALPHABET}


def chi_squared(text: str) -> float:
    """Pirson xi-kvadrat mezoni: matn ingliz tili taqsimotidan qanchalik farq qiladi.
    chi2 = sum (O_i - E_i)^2 / E_i,  E_i = N * p_i. Kichik qiymat - ingliz matniga yaqin."""
    f = frequencies(text)
    n = sum(f.values())
    if n == 0:
        return float("inf")
    total = 0.0
    for ch in ALPHABET:
        e = n * EN_FREQ[ch] / 100
        total += (f[ch] - e) ** 2 / e
    return total


def index_of_coincidence(text: str) -> float:
    """Fridman moslik indeksi: IC = sum n_i(n_i-1) / (N(N-1))."""
    f = frequencies(text)
    n = sum(f.values())
    if n < 2:
        return 0.0
    return sum(v * (v - 1) for v in f.values()) / (n * (n - 1))


def friedman_key_length(text: str) -> float:
    """Fridman formulasi bo'yicha Vijiner kaliti uzunligining bahosi."""
    n = len(only_letters(text))
    ic = index_of_coincidence(text)
    den = (n - 1) * ic - IC_RANDOM * n + IC_ENGLISH
    if den <= 0:
        return float("inf")
    return (IC_ENGLISH - IC_RANDOM) * n / den


def classify(text: str) -> str:
    """IC qiymati bo'yicha shifr turini taxmin qiladi."""
    ic = index_of_coincidence(text)
    if ic >= 0.058:
        return "monoalfavitli (Sezar, affin yoki oddiy almashtirish)"
    if ic >= 0.040:
        return "polialfavitli (Vijiner turidagi)"
    return "tasodifiyga yaqin (kalit juda uzun yoki zamonaviy shifr)"
