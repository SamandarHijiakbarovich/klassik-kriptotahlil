"""Nazorat misollari (qo'lda hisoblangan) va kriptotahlil testlari.
Ishga tushirish:  python3 -m unittest -v"""
import os
import unittest

from kripto.stats import index_of_coincidence, chi_squared, only_letters, frequencies
from kripto.ciphers import (caesar_encrypt, caesar_decrypt, affine_encrypt, affine_decrypt,
                            vigenere_encrypt, vigenere_decrypt, mod_inverse, VALID_A)
from kripto.attacks import break_caesar, break_affine, break_vigenere, kasiski, auto_break

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "samples")


def sample(name):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as f:
        return f.read()


class T1_Ciphers(unittest.TestCase):
    """1-nazorat misoli: shifrlash qo'lda hisoblangan natija bilan solishtiriladi."""

    def test_caesar_manual(self):
        # A(0)+3=D, T(19)+3=W(22), C(2)+3=F, K(10)+3=N, W(22)+3=Z(25), N(13)+3=Q(16)
        self.assertEqual(caesar_encrypt("ATTACKATDAWN", 3), "DWWDFNDWGDZQ")
        self.assertEqual(caesar_decrypt("DWWDFNDWGDZQ", 3), "ATTACKATDAWN")

    def test_affine_manual(self):
        # a=5, b=8: A(0)->8=I, F(5)->33 mod 26=7=H, I(8)->48 mod 26=22=W, N(13)->73 mod 26=21=V
        self.assertEqual(affine_encrypt("AFFINECIPHER", 5, 8), "IHHWVCSWFRCP")
        self.assertEqual(affine_decrypt("IHHWVCSWFRCP", 5, 8), "AFFINECIPHER")

    def test_vigenere_manual(self):
        # A+L=L, T+E=X, T+M=F, A+O=O, C+N=P, K+L=V ...
        self.assertEqual(vigenere_encrypt("ATTACKATDAWN", "LEMON"), "LXFOPVEFRNHR")
        self.assertEqual(vigenere_decrypt("LXFOPVEFRNHR", "LEMON"), "ATTACKATDAWN")

    def test_case_and_punctuation_preserved(self):
        s = "Hello, World! 2026"
        self.assertEqual(vigenere_decrypt(vigenere_encrypt(s, "KEY"), "KEY"), s)
        self.assertEqual(affine_decrypt(affine_encrypt(s, 7, 3), 7, 3), s)


class T2_Math(unittest.TestCase):
    """2-nazorat misoli: modul arifmetikasi va statistik ko'rsatkichlar."""

    def test_mod_inverse(self):
        self.assertEqual(mod_inverse(5), 21)    # 5*21 = 105 = 4*26 + 1
        self.assertEqual(mod_inverse(7), 15)    # 7*15 = 105
        self.assertEqual(len(VALID_A), 12)      # phi(26) = 12
        with self.assertRaises(ValueError):
            mod_inverse(13)

    def test_ic_manual(self):
        # "AABB": n_A = n_B = 2, N = 4 -> (2*1 + 2*1) / (4*3) = 1/3
        self.assertAlmostEqual(index_of_coincidence("AABB"), 1 / 3)
        self.assertEqual(index_of_coincidence("ABCD"), 0.0)

    def test_frequencies(self):
        f = frequencies("Aa b!")
        self.assertEqual((f["A"], f["B"], f["C"]), (2, 1, 0))
        self.assertEqual(only_letters("O'zbek 2026"), "OZBEK")

    def test_chi_squared_prefers_english(self):
        p = sample("plain.txt")
        self.assertLess(chi_squared(p), chi_squared(caesar_encrypt(p, 7)))


class T3_Attacks(unittest.TestCase):
    """3-nazorat misoli: kalitni bilmasdan ochiq matnni tiklash."""

    def test_break_caesar_short(self):
        self.assertEqual(break_caesar("DWWDFN DW GDZQ")[0].key, "3")

    def test_break_caesar_sample(self):
        self.assertEqual(break_caesar(sample("caesar.txt"))[0].plaintext, sample("plain.txt"))

    def test_break_affine_sample(self):
        best = break_affine(sample("affine.txt"))[0]
        self.assertEqual(best.key, "a=5, b=8")

    def test_kasiski_manual(self):
        # "ABC" 0 va 18 pozitsiyalarda takrorlanadi -> masofa 18 = 2*3*3
        d, f = kasiski("ABCXXXXXXXXXXXXXXXABC", 3, 3)
        self.assertIn(("ABC", 18), d)
        for k in (2, 3, 6, 9, 18):
            self.assertIn(k, f)

    def test_break_vigenere_sample(self):
        r = break_vigenere(sample("vigenere.txt"))
        self.assertEqual(r.key_length, 6)
        self.assertEqual(r.key, "KRIPTO")
        self.assertEqual(r.plaintext, sample("plain.txt"))

    def test_auto_detect(self):
        self.assertEqual(auto_break(sample("vigenere.txt"))[0], "Vijiner")
        self.assertEqual(auto_break(sample("affine.txt"))[0], "affin")
        self.assertEqual(auto_break(sample("caesar.txt"))[0], "Sezar")


if __name__ == "__main__":
    unittest.main(verbosity=2)
