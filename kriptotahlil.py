#!/usr/bin/env python3
"""Klassik shifrlar kriptotahlili - konsol interfeysi.

Misollar:
  python3 kriptotahlil.py encrypt -c vigenere -k KRIPTO -i samples/plain.txt -o samples/vigenere.txt
  python3 kriptotahlil.py analyze -i samples/vigenere.txt
  python3 kriptotahlil.py break   -c auto -i samples/vigenere.txt -o natija.txt
"""
import argparse
import sys

from kripto import __version__
from kripto.stats import ALPHABET, EN_FREQ, frequencies, index_of_coincidence, chi_squared, classify, \
    friedman_key_length, only_letters
from kripto.ciphers import (caesar_encrypt, caesar_decrypt, affine_encrypt, affine_decrypt,
                            vigenere_encrypt, vigenere_decrypt)
from kripto.attacks import break_caesar, break_affine, break_vigenere, auto_break


def read_input(args) -> str:
    if args.input:
        with open(args.input, encoding="utf-8") as f:
            return f.read()
    if args.text is not None:
        return args.text
    return sys.stdin.read()


def write_output(args, text: str):
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text if text.endswith("\n") else text + "\n")
        print(f"[+] Natija faylga yozildi: {args.output}")


def parse_affine_key(k: str):
    try:
        a, b = (int(x) for x in k.split(","))
        return a, b
    except ValueError:
        sys.exit("Affin kaliti 'a,b' ko'rinishida beriladi, masalan: -k 5,8")


def cmd_crypt(args, decrypt: bool):
    text = read_input(args)
    if args.cipher == "caesar":
        out = (caesar_decrypt if decrypt else caesar_encrypt)(text, int(args.key))
    elif args.cipher == "affine":
        a, b = parse_affine_key(args.key)
        out = (affine_decrypt if decrypt else affine_encrypt)(text, a, b)
    else:
        out = (vigenere_decrypt if decrypt else vigenere_encrypt)(text, args.key)
    print(out.rstrip("\n"))
    write_output(args, out)


def preview(text: str, n: int) -> str:
    return " ".join(text.split())[:n]


def bar(v, scale=2.0):
    return "#" * int(round(v * scale))


def cmd_analyze(args):
    text = read_input(args)
    f = frequencies(text)
    n = sum(f.values())
    if n == 0:
        sys.exit("Matnda lotin harflari topilmadi")
    print(f"Harflar soni N = {n}")
    print(f"{'Harf':4} {'Soni':>5} {'Matn,%':>7} {'Ingliz,%':>8}  Gistogramma")
    for ch, cnt in sorted(f.items(), key=lambda t: -t[1])[: args.top]:
        p = 100 * cnt / n
        print(f"{ch:4} {cnt:5d} {p:7.2f} {EN_FREQ[ch]:8.2f}  {bar(p)}")
    ic = index_of_coincidence(text)
    print(f"Moslik indeksi IC = {ic:.4f}  (ingliz tili ~0.0667, tasodifiy ~0.0385)")
    print(f"Xi-kvadrat (ingliz tiliga nisbatan) = {chi_squared(text):.1f}")
    print(f"Fridman bo'yicha kalit uzunligi ~ {friedman_key_length(text):.2f}")
    print(f"Xulosa: {classify(text)}")


def cmd_break(args):
    text = read_input(args)
    if len(only_letters(text)) < 20:
        print("[!] Ogohlantirish: matn juda qisqa, statistik tahlil ishonchsiz bo'lishi mumkin")
    if args.cipher in ("caesar", "affine"):
        cands = (break_caesar if args.cipher == "caesar" else break_affine)(text, args.top)
        print(f"{'#':>2}  {'Kalit':12} {'chi2':>8}  Ochiq matn (boshi)")
        for i, c in enumerate(cands, 1):
            print(f"{i:2d}  {c.key:12} {c.score:8.1f}  {preview(c.plaintext, args.width)}")
        best = cands[0]
        print(f"[+] Eng ehtimolli kalit: {best.key}")
        write_output(args, best.plaintext)
    elif args.cipher == "vigenere":
        r = break_vigenere(text, args.max_len)
        print(f"Fridman bahosi: L ~ {r.friedman:.2f}")
        print("Kasiski (bo'luvchi: soni): " + ", ".join(f"{f}:{c}" for f, c in r.kasiski_top))
        print("Ustunlar o'rtacha IC:")
        for L, ic in r.ic_table[: args.max_len]:
            mark = "  <== tanlandi" if L == r.key_length else ""
            print(f"  L={L:2d}  IC={ic:.4f}  {bar(ic * 100, 3)}{mark}")
        print(f"[+] Kalit uzunligi: {r.key_length}, kalit: {r.key}, chi2 = {r.score:.1f}")
        print(preview(r.plaintext, args.width * 2))
        write_output(args, r.plaintext)
    else:
        kind, key, p, score = auto_break(text)
        print(f"[+] IC = {index_of_coincidence(text):.4f} -> shifr turi: {kind}")
        print(f"[+] Kalit: {key}   chi2 = {score:.1f}")
        print(preview(p, args.width * 2))
        write_output(args, p)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="kriptotahlil",
                                 description="Klassik shifrlar (Sezar, affin, Vijiner) va ularning kriptotahlili")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def io(p):
        p.add_argument("-i", "--input", help="kirish fayli (UTF-8)")
        p.add_argument("-t", "--text", help="matnni to'g'ridan-to'g'ri berish")
        p.add_argument("-o", "--output", help="natijani yozish uchun fayl")

    for name, hlp in (("encrypt", "shifrlash"), ("decrypt", "ma'lum kalit bilan deshifrlash")):
        p = sub.add_parser(name, help=hlp)
        p.add_argument("-c", "--cipher", choices=["caesar", "affine", "vigenere"], required=True)
        p.add_argument("-k", "--key", required=True, help="Sezar: 3 | affin: 5,8 | Vijiner: KRIPTO")
        io(p)
    p = sub.add_parser("analyze", help="chastota tahlili, IC, shifr turini aniqlash")
    p.add_argument("--top", type=int, default=26)
    io(p)
    p = sub.add_parser("break", help="kalitni bilmasdan kriptotahlil")
    p.add_argument("-c", "--cipher", choices=["auto", "caesar", "affine", "vigenere"], default="auto")
    p.add_argument("--top", type=int, default=5, help="nechta nomzod ko'rsatilsin")
    p.add_argument("--max-len", type=int, default=12, help="Vijiner kalitining maksimal uzunligi")
    p.add_argument("--width", type=int, default=60)
    io(p)

    args = ap.parse_args(argv)
    try:
        if args.cmd in ("encrypt", "decrypt"):
            cmd_crypt(args, args.cmd == "decrypt")
        elif args.cmd == "analyze":
            cmd_analyze(args)
        else:
            cmd_break(args)
    except FileNotFoundError as e:
        sys.exit(f"[x] Fayl topilmadi: {e.filename}")
    except ValueError as e:
        sys.exit(f"[x] Xato: {e}")


if __name__ == "__main__":
    main()
