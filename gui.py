#!/usr/bin/env python3
"""Klassik shifrlar kriptotahlili - grafik interfeys (Tkinter)."""
import argparse
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from kripto.stats import ALPHABET, EN_FREQ, frequencies, index_of_coincidence, chi_squared, classify
from kripto.ciphers import (caesar_encrypt, caesar_decrypt, affine_encrypt, affine_decrypt,
                            vigenere_encrypt, vigenere_decrypt)
from kripto.attacks import break_caesar, break_affine, break_vigenere, auto_break

CIPHERS = {"Avtomatik": "auto", "Sezar": "caesar", "Affin": "affine", "Vijiner": "vigenere"}
MODES = ["Kriptotahlil (kalitsiz)", "Shifrlash", "Deshifrlash"]


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Klassik shifrlar kriptotahlili v1.0 - 4-jamoa")
        self.geometry("1180x760")
        self.configure(padx=10, pady=8)
        style = ttk.Style(self); style.theme_use("clam")

        top = ttk.Frame(self); top.pack(fill="x")
        ttk.Button(top, text="Fayldan ochish", command=self.open_file).pack(side="left")
        ttk.Label(top, text="  Rejim:").pack(side="left")
        self.mode = ttk.Combobox(top, values=MODES, state="readonly", width=24); self.mode.current(0)
        self.mode.pack(side="left")
        ttk.Label(top, text="  Shifr:").pack(side="left")
        self.cipher = ttk.Combobox(top, values=list(CIPHERS), state="readonly", width=12); self.cipher.current(0)
        self.cipher.pack(side="left")
        ttk.Label(top, text="  Kalit:").pack(side="left")
        self.key = ttk.Entry(top, width=14); self.key.pack(side="left")
        ttk.Button(top, text="Bajarish", command=self.run).pack(side="left", padx=8)
        ttk.Button(top, text="Natijani saqlash", command=self.save_file).pack(side="left")

        mid = ttk.Frame(self); mid.pack(fill="both", expand=True, pady=6)
        for i, title in enumerate(("Kirish matni (shifrmatn)", "Natija")):
            fr = ttk.LabelFrame(mid, text=title); fr.grid(row=0, column=i, sticky="nsew", padx=3)
            t = tk.Text(fr, wrap="word", font=("Consolas", 10), height=14)
            t.pack(fill="both", expand=True)
            setattr(self, "inp" if i == 0 else "out", t)
        mid.columnconfigure(0, weight=1); mid.columnconfigure(1, weight=1); mid.rowconfigure(0, weight=1)

        bottom = ttk.Frame(self); bottom.pack(fill="both", expand=True)
        cf = ttk.LabelFrame(bottom, text="Harflar chastotasi: shifrmatn (ko'k) va ingliz tili (kulrang), %")
        cf.pack(side="left", fill="both", expand=True, padx=3)
        self.canvas = tk.Canvas(cf, bg="white", height=250); self.canvas.pack(fill="both", expand=True)
        lf = ttk.LabelFrame(bottom, text="Tahlil jurnali"); lf.pack(side="left", fill="both", padx=3)
        self.log = tk.Text(lf, width=52, font=("Consolas", 10), bg="#f6f8fa"); self.log.pack(fill="both", expand=True)

    # ------------------------------------------------------------ fayllar
    def open_file(self, path=None):
        path = path or filedialog.askopenfilename(filetypes=[("Matn", "*.txt"), ("Barchasi", "*.*")])
        if path:
            with open(path, encoding="utf-8") as f:
                self.inp.delete("1.0", "end"); self.inp.insert("1.0", f.read())
            self.say(f"Fayl ochildi: {path.split('/')[-1]}")

    def save_file(self):
        path = filedialog.asksaveasfilename(defaultextension=".txt")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.out.get("1.0", "end-1c"))
            self.say(f"Saqlandi: {path}")

    def say(self, s):
        self.log.insert("end", s + "\n"); self.log.see("end")

    # ------------------------------------------------------------ asosiy
    def run(self):
        text = self.inp.get("1.0", "end-1c")
        if not text.strip():
            messagebox.showwarning("Diqqat", "Kirish matni bo'sh"); return
        mode, c, key = self.mode.get(), CIPHERS[self.cipher.get()], self.key.get().strip()
        try:
            if mode == MODES[0]:
                result = self.attack(text, c)
            else:
                result = self.crypt(text, c, key, decrypt=(mode == MODES[2]))
        except ValueError as e:
            messagebox.showerror("Xato", str(e)); return
        self.out.delete("1.0", "end"); self.out.insert("1.0", result)
        self.draw(text)

    def crypt(self, text, c, key, decrypt):
        if c == "auto":
            raise ValueError("Shifrlash uchun shifr turini tanlang")
        if c == "caesar":
            return (caesar_decrypt if decrypt else caesar_encrypt)(text, int(key))
        if c == "affine":
            a, b = (int(x) for x in key.split(","))
            return (affine_decrypt if decrypt else affine_encrypt)(text, a, b)
        return (vigenere_decrypt if decrypt else vigenere_encrypt)(text, key)

    def attack(self, text, c):
        ic = index_of_coincidence(text)
        self.say(f"IC = {ic:.4f} -> {classify(text)}")
        if c == "auto":
            kind, key, p, score = auto_break(text)
            self.say(f"Aniqlangan shifr: {kind}")
            if kind == "Vijiner":
                c = "vigenere"
            else:
                self.say(f"Kalit: {key}   chi2 = {score:.1f}")
                return p
        if c in ("caesar", "affine"):
            cands = (break_caesar if c == "caesar" else break_affine)(text, 3)
            for i, cd in enumerate(cands, 1):
                self.say(f"{i}) kalit {cd.key:12} chi2 = {cd.score:8.1f}")
            return cands[0].plaintext
        r = break_vigenere(text)
        self.say(f"Fridman: L ~ {r.friedman:.2f}")
        self.say("Kasiski: " + ", ".join(f"{f}:{n}" for f, n in r.kasiski_top[:5]))
        for L, v in r.ic_table[:8]:
            self.say(f"  L={L}  IC={v:.4f}" + ("  <==" if L == r.key_length else ""))
        self.say(f"Kalit: {r.key} (L = {r.key_length}), chi2 = {r.score:.1f}")
        return r.plaintext

    def draw(self, text):
        cv = self.canvas; cv.delete("all"); cv.update_idletasks()
        W, H = cv.winfo_width(), cv.winfo_height()
        f = frequencies(text); n = max(sum(f.values()), 1)
        mx = max(max(100 * v / n for v in f.values()), 13)
        bw = (W - 40) / 26
        for i, ch in enumerate(ALPHABET):
            x = 20 + i * bw
            for j, (val, col) in enumerate(((100 * f[ch] / n, "#2f6db5"), (EN_FREQ[ch], "#b8b8b8"))):
                h = (H - 40) * val / mx
                cv.create_rectangle(x + 2 + j * bw * 0.42, H - 22 - h, x + 2 + (j + 1) * bw * 0.42, H - 22,
                                    fill=col, outline="")
            cv.create_text(x + bw / 2, H - 10, text=ch, font=("Consolas", 9))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--demo", help="namuna faylni ochib, avtomatik tahlil qilish")
    ap.add_argument("--snap", help="(hujjatlashtirish uchun) oyna rasmini saqlab chiqish")
    ap.add_argument("--cipher", default="Avtomatik")
    args = ap.parse_args()
    app = App()
    if args.demo:
        app.open_file(args.demo); app.cipher.set(args.cipher)
        app.after(400, app.run)
    if args.snap:
        def snap():
            from PIL import ImageGrab
            import ctypes
            from ctypes import wintypes
            app.update()
            hwnd = ctypes.windll.user32.GetParent(app.winfo_id())
            r = wintypes.RECT()  # oynaning haqiqiy chegaralari (DWMWA_EXTENDED_FRAME_BOUNDS = 9)
            ctypes.windll.dwmapi.DwmGetWindowAttribute(hwnd, 9, ctypes.byref(r), ctypes.sizeof(r))
            ImageGrab.grab((r.left, r.top, r.right, r.bottom), all_screens=True).save(args.snap)
            app.destroy()
        app.after(1500, snap)
    app.mainloop()


if __name__ == "__main__":
    main()
