# Klassik shifrlar kriptotahlili (kriptotahlil v1.0)

"Kriptografiya usullari" fani, 2-mustaqil ish, 2-mavzu: **klassik shifrlarning kriptotahlilini amalga oshiruvchi dasturiy ta'minot**.
0271-23 SAXo' guruhi, 4-jamoa.

Dastur Sezar, affin va Vijiner shifrlari bilan shifrlangan matnni **kalitni bilmasdan** ochadi:

| Shifr | Hujum usuli | Kalitlar fazosi |
|---|---|---|
| Sezar | to'liq tanlash + xi-kvadrat mezoni | 26 |
| Affin | to'liq tanlash + xi-kvadrat mezoni | 12 · 26 = 312 |
| Vijiner | Kasiski usuli, Fridman moslik indeksi, ustunlar bo'yicha chastota tahlili | 26^L |

Shifr turi moslik indeksi (IC) bo'yicha avtomatik aniqlanadi.

## O'rnatish

Python 3.8 yoki undan yuqori versiya kerak. Asosiy qism faqat standart kutubxonadan foydalanadi.
Grafik interfeys uchun `tkinter` kerak (Windows'da Python bilan birga o'rnatiladi; Ubuntu'da `sudo apt install python3-tk`).

```bash
git clone <repozitoriy-havolasi>
cd klassik_kriptotahlil
```

## Foydalanish qo'llanmasi (konsol)

```bash
# yordam
python3 kriptotahlil.py --help

# shifrlash / deshifrlash (kalit: Sezar - 3, affin - 5,8, Vijiner - KRIPTO)
python3 kriptotahlil.py encrypt -c vigenere -k KRIPTO -i samples/plain.txt -o shifr.txt
python3 kriptotahlil.py decrypt -c affine -k 5,8 -t "IHHWVCSWFRCP"

# chastota tahlili, IC, shifr turini aniqlash
python3 kriptotahlil.py analyze -i samples/caesar.txt

# kriptotahlil (kalitsiz ochish)
python3 kriptotahlil.py break -c caesar   -i samples/caesar.txt
python3 kriptotahlil.py break -c affine   -i samples/affine.txt
python3 kriptotahlil.py break -c vigenere -i samples/vigenere.txt
python3 kriptotahlil.py break -c auto     -i samples/vigenere.txt -o natija.txt
```

Parametrlar: `-i` – kirish fayli, `-t` – matnni to'g'ridan-to'g'ri berish, `-o` – natija fayli,
`--top` – ko'rsatiladigan nomzodlar soni, `--max-len` – Vijiner kalitining maksimal uzunligi.

## Grafik interfeys

```bash
python3 gui.py
```

1. **Fayldan ochish** tugmasi bilan shifrmatnni yuklang yoki matnni chap oynaga joylashtiring.
2. Rejimni tanlang: *Kriptotahlil (kalitsiz)*, *Shifrlash* yoki *Deshifrlash*.
3. Shifr turini tanlang (*Avtomatik* – IC bo'yicha aniqlanadi) va kerak bo'lsa kalitni kiriting.
4. **Bajarish** tugmasini bosing: natija o'ng oynada, tahlil bosqichlari jurnalda, chastota gistogrammasi pastda chiqadi.
5. **Natijani saqlash** tugmasi bilan natijani faylga yozing.

## Testlar

```bash
python3 -m unittest -v
```

14 ta test: qo'lda hisoblangan nazorat misollari (ATTACKATDAWN → DWWDFNDWGDZQ, AFFINECIPHER → IHHWVCSWFRCP,
ATTACKATDAWN + LEMON → LXFOPVEFRNHR), modul arifmetikasi, IC va namunaviy shifrmatnlarni buzish.

## Tuzilishi

```
kripto/stats.py     – chastotalar, xi-kvadrat, moslik indeksi, Fridman formulasi
kripto/ciphers.py   – Sezar, affin, Vijiner shifrlari, kengaytirilgan Evklid algoritmi
kripto/attacks.py   – kriptotahlil algoritmlari (to'liq tanlash, Kasiski, IC, avtomatik rejim)
kriptotahlil.py     – konsol interfeysi
gui.py              – grafik interfeys (Tkinter)
tests/              – nazorat misollari
samples/            – namunaviy ochiq matn va shifrmatnlar
```

Cheklov: chastota jadvali ingliz tili uchun; qisqa (≈ 50 harfdan kam) matnlarda statistik usullar xato berishi mumkin.
