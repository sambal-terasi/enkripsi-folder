"""
demo.py — Jalankan ini untuk melihat bukti kerja modul, tanpa perlu paham kode.

    python demo.py

Skrip ini membuat folder contoh, mengunci, mencoba password salah,
membuka dengan password benar, lalu membandingkan hash sebelum dan sesudah.
Semua output cocok untuk di-screenshot ke PPT.
"""

import os
import shutil
import tempfile
import time
from pathlib import Path

import crypto_core as cc
import vault

PASSWORD = "Stego2026!Aman"


def garis(char="=", n=66):
    print(char * n)


def buat_contoh(root: Path):
    """Campuran file: teks (bisa dikompres) dan gambar (sudah padat)."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "laporan.txt").write_text(
        "Laporan praktikum keamanan komputer. " * 40, encoding="utf-8"
    )
    (root / "catatan.txt").write_text(
        "password wifi lab: jangan disebar\n", encoding="utf-8"
    )
    # os.urandom = data acak, sifatnya sama seperti isi PNG/JPG asli:
    # sudah padat, jadi zlib tidak bisa memadatkannya lagi.
    (root / "gambar.png").write_bytes(os.urandom(10_240))
    sub = root / "foto"
    sub.mkdir(exist_ok=True)
    (sub / "screenshot.png").write_bytes(os.urandom(20_480))


def daftar_isi(root: Path):
    for p in sorted(root.rglob("*")):
        if p.is_file():
            print(f"   {p.relative_to(root).as_posix():<32} {p.stat().st_size:>8,} byte")


def hash_semua(root: Path) -> dict:
    return {
        p.relative_to(root).as_posix(): vault.sha256_file(p)
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def main():
    base = Path(tempfile.mkdtemp(prefix="demo-vault-"))
    folder = base / "Rahasia"
    try:
        garis()
        print("LANGKAH 1 — Folder contoh sebelum dikunci")
        garis()
        buat_contoh(folder)
        print(f"Lokasi: {folder}\n")
        daftar_isi(folder)
        ukuran_awal = {
            p.relative_to(folder).as_posix(): p.stat().st_size
            for p in folder.rglob("*")
            if p.is_file()
        }
        hash_awal = hash_semua(folder)

        garis()
        print("LANGKAH 2 — Kunci folder (password: %s)" % PASSWORD)
        garis()
        t0 = time.time()
        hasil = vault.lock_folder(folder, PASSWORD)
        durasi = time.time() - t0
        print(f"\nSelesai dalam {durasi:.2f} detik")
        print(f"File terkunci : {hasil['jumlah']}")
        print(f"Ukuran asli   : {hasil['total_asli']:,} byte")
        print(f"Ukuran .vlt   : {hasil['total_vlt']:,} byte")
        if hasil["total_asli"]:
            rasio = hasil["total_vlt"] / hasil["total_asli"] * 100
            print(f"Rasio         : {rasio:.1f}% dari ukuran asli")

        garis()
        print("LANGKAH 3 — Isi folder setelah dikunci")
        garis()
        daftar_isi(folder)

        garis()
        print("LANGKAH 4 — Coba buka dengan password SALAH")
        garis()
        try:
            vault.unlock_folder(folder, "password-tebakan")
            print("!! SEHARUSNYA GAGAL — ada bug")
        except cc.AuthError as exc:
            print(f"Ditolak: {exc}")
            print("Folder tetap utuh, tidak ada file yang hilang.")

        garis()
        print("LANGKAH 5 — Buka dengan password BENAR")
        garis()
        vault.unlock_folder(folder, PASSWORD)
        hash_akhir = hash_semua(folder)

        garis()
        print("LANGKAH 6 — Bandingkan hash SHA-256 sebelum vs sesudah")
        garis()
        semua_sama = True
        for nama, h in hash_awal.items():
            cocok = hash_akhir.get(nama) == h
            semua_sama &= cocok
            print(f"   {'SAMA ' if cocok else 'BEDA '} {nama}")
            print(f"          sebelum: {h[:32]}...")
            print(f"          sesudah: {(hash_akhir.get(nama) or '(hilang)')[:32]}...")

        garis()
        print("LANGKAH 7 — Efek kompresi per file (jujur, apa adanya)")
        garis()
        print(f"   {'File':<24} {'Asli':>10} {'Dalam .vlt':>12}  Keterangan")
        for nama, ukuran in ukuran_awal.items():
            blob = cc.encrypt_blob(
                (folder / nama).read_bytes(), PASSWORD, stored_name="x.vlt"
            )
            ket = "mengecil" if len(blob) < ukuran else "sedikit membesar"
            print(f"   {nama:<24} {ukuran:>10,} {len(blob):>12,}  {ket}")
        print("\n   Teks berulang mengecil drastis karena zlib.")
        print("   Gambar/PNG nyaris tidak mengecil: isinya sudah padat.")
        print("   Tambahan tetap 63 byte per file (header 47 + tag 16).")

        garis()
        print("HASIL AKHIR:", "SEMUA FILE KEMBALI IDENTIK ✅" if semua_sama else "ADA YANG BEDA ❌")
        garis()

        blob = cc.encrypt_blob((folder / "laporan.txt").read_bytes(), PASSWORD)
        print("\nCuplikan 47 byte header file .vlt (hex):")
        print("  ", blob[:47].hex(" "))
        print("\n  '47 56 4c 54' = GVLT | '01' versi | '01' flag kompres")
        print("  sisanya salt acak, parameter scrypt, nonce, dan panjang asli.")
        print("  Sesudah byte ke-47: ciphertext — tidak ada pola yang bisa dibaca.\n")

    finally:
        shutil.rmtree(base, ignore_errors=True)
        print(f"(folder demo {base} sudah dibersihkan)")


if __name__ == "__main__":
    main()
