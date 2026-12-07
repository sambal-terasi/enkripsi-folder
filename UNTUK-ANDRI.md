# Bagian Enkripsi — Catatan Serah Terima

Modul enkripsi folder untuk proyek akhir Kelompok 3.
Dikerjakan oleh Gilar Pranakusuma.

---

## Apa ini

Folder dikunci dengan password: isi file dienkripsi, nama aslinya diganti
hash acak, dan hanya bisa dibuka dengan password yang benar. Konsepnya
sama seperti VeraCrypt, tapi **per file**, bukan per volume.

Ini mengisi bagian **[Hard] Enkripsi** di pembagian tugas, dan menjadi
komponen langkah 6 di alur proyek (enkripsi sebelum upload ke Drive).

---

## Cara verifikasi (3 perintah, tidak menyentuh file Anda)

```bat
python -m pip install cryptography
python demo.py
python -m unittest -v test_crypto
```

`demo.py` membuat folder sementara, mengunci, membuka, membandingkan hash,
lalu menghapus folder itu sendiri. Aman dijalankan kapan saja.

`test_crypto` harus berakhir dengan:

```
Ran 20 tests in ...s
OK
```

Kalau mau lihat tampilannya: `python gui.py`

---

## Isi paket

| File | Isi |
|---|---|
| `crypto_core.py` | scrypt → HKDF → AES-256-GCM, format container `.vlt` |
| `vault.py` | lapisan folder: kunci / buka / status (CLI) |
| `gui.py` | tampilan tkinter, 3 tombol |
| `demo.py` | demo otomatis, output siap di-screenshot |
| `test_crypto.py` | 20 uji otomatis |
| `README.md` | dokumentasi teknis + bahan PPT + tabel perbandingan VeraCrypt |
| `requirements-enkripsi.txt` | dependensi (hanya `cryptography`) — namanya sengaja bukan `requirements.txt` supaya tidak menimpa punya kelompok |
| `latihan-folder/` | folder contoh untuk latihan |

`README.md` sudah memuat: cara kerja, tabel format `.vlt` 47 byte,
hasil pengujian, keterbatasan vs VeraCrypt, dan kerangka slide.

---

## Ringkas teknis (untuk PPT)

```
password + salt(16B acak)
    → scrypt(N=2^14, r=8, p=1)  ~16 MB, ~0,1 detik
    → kunci induk 32B
    → HKDF("gvlt/data/v1")     → kunci data
    → HKDF("gvlt/manifest/v1") → kunci manifest

isi file → zlib (kalau mengecil) → AES-256-GCM(nonce 12B acak) → ciphertext+tag
```

Container `.vlt`:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `GVLT` |
| 4 | 1 | versi |
| 5 | 1 | flags (bit 0 = dikompres) |
| 6 | 2 | reserved |
| 8 | 16 | salt |
| 24 | 3 | log2(N), r, p |
| 27 | 12 | nonce |
| 39 | 8 | panjang plaintext |
| 47 | … | ciphertext + tag 16B |

Tiga hal yang membedakan ini dari enkripsi naif:

1. **Bukti dulu, hapus belakangan** — tiap file didekripsi ulang dari `.tmp`
   dan dibandingkan SHA-256 sebelum plaintext dihapus. Gagal satu file =
   seluruh proses dibatalkan.
2. **Nama file ikut disembunyikan** — nama asli ada di manifest terenkripsi,
   bukan di nama file. ZIP berpassword tidak bisa ini.
3. **Path traversal ditolak** — nama dari manifest divalidasi, `..` dan path
   absolut tidak bisa dipakai menulis keluar folder.

---

## Status

| Item | Status |
|---|---|
| Kode inti + lapisan folder | selesai |
| GUI | selesai |
| Uji otomatis (20) | semua lulus |
| Dokumentasi + bahan PPT | selesai |
| `change-password` | belum |
| Wipe/overwrite plaintext | belum |
| Integrasi ke upload Drive | **butuh keputusan Anda** |

---

## Yang perlu diputuskan

`tes_cloud_drive.py` hanya mengizinkan `.jpg`, `.jpeg`, `.png`
(`EKSTENSI_DIIZINKAN`). Hasil enkripsi berekstensi `.vlt`, jadi akan
ditolak. Dua pilihan:

**Opsi A** — simpan ciphertext dengan ekstensi `.png`.
Nol perubahan di file Drive. Efek sampingnya justru bagus untuk demo:
"file terlihat seperti gambar, isinya ciphertext".

**Opsi B** — tambahkan `.vlt` ke `EKSTENSI_DIIZINKAN` di `tes_cloud_drive.py`.
Lebih jujur secara format, tapi menyentuh file bagian Drive.

Saya condong ke **A** supaya tidak perlu mengubah bagian orang lain.
Silakan dipilih.

---

## Etika (untuk bab jurnal)

Modul ini **bisa dibalik** (ada password), dijalankan di perangkat sendiri,
untuk praktikum. Ransomware adalah kebalikannya: tidak bisa dibalik dan
berjalan tanpa izin. Bagian ini sebaiknya masuk bab deteksi/mitigasi, bukan
disembunyikan.
