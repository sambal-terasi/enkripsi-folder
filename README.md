# Vault Folder — Enkripsi Folder dengan Password

Modul enkripsi folder untuk proyek akhir Keamanan Komputer + Kripto & Stegano
(Kelompok 3, Tekkom UPI). Konsepnya sama seperti VeraCrypt: folder dikunci,
isinya tidak bisa dibaca, hanya terbuka dengan password yang benar.

Bedanya: ini **per-file**, bukan per-volume. Lihat bagian Keterbatasan.

---

## Isi folder ini

| File | Fungsi |
|---|---|
| `crypto_core.py` | Inti kriptografi: scrypt → AES-256-GCM, format container `.vlt` |
| `vault.py` | Lapisan folder: scan, kunci, buka, status (CLI) |
| `gui.py` | Tampilan tkinter (3 tombol) |
| `demo.py` | Demo otomatis, output siap di-screenshot untuk PPT |
| `test_crypto.py` | 20 uji otomatis |
| `latihan-folder/` | Folder contoh untuk latihan (aman dipakai) |
| `PANDUAN.md` | Langkah-langkah dari nol, untuk yang belum pernah pakai terminal |

---

## Cara pakai (ringkas)

Buka terminal di folder ini, lalu:

```bat
python vault.py lock   "C:\path\folder\rahasia"
python vault.py unlock "C:\path\folder\rahasia"
python vault.py status "C:\path\folder\rahasia"
```

Atau tampilan grafis:

```bat
python gui.py
```

Atau lihat bukti kerjanya tanpa menyentuh file sendiri:

```bat
python demo.py
```

Uji otomatis:

```bat
python -m unittest -v test_crypto
```

---

## Cara kerjanya

### 1. Password → kunci

```
password + salt acak (16 byte)  --scrypt(N=2^14, r=8, p=1)-->  kunci induk 32 byte
kunci induk  --HKDF-SHA256(info="gvlt/data/v1")-->  kunci AES 32 byte
```

scrypt sengaja lambat dan boros memori (~16 MB per percobaan). Menebak
password secara massal jadi mahal, sementara pengguna sah hanya menunggu
sekitar 0,1 detik.

### 2. Enkripsi

```
isi file --zlib (kalau mengecil)--> AES-256-GCM --> ciphertext + tag 16 byte
```

Urutannya **kompres dulu, baru enkripsi**. Kalau dibalik, tidak ada gunanya:
ciphertext itu acak, tidak bisa dipadatkan.

### 3. Format container `.vlt`

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `GVLT` |
| 4 | 1 | versi (1) |
| 5 | 1 | flags (bit 0 = payload dikompres) |
| 6 | 2 | reserved |
| 8 | 16 | salt (acak, baru tiap file) |
| 24 | 1 | log2(N) scrypt |
| 25 | 1 | r |
| 26 | 1 | p |
| 27 | 12 | nonce (acak, baru tiap enkripsi) |
| 39 | 8 | panjang plaintext asli |
| 47 | … | ciphertext + tag 16 byte |

Salt per file ⇒ tiap file punya kunci sendiri. Satu file jebol tidak
membuka file lain.

### 4. Manifest

Nama asli file **tidak** disimpan di nama file. Nama fisiknya acak
(`3b52094272a06c05…vlt`). Pemetaan nama asli ↔ nama acak disimpan di
`.vault-manifest`, yang juga terenkripsi.

```json
{
  "version": 1,
  "entries": [
    {"name": "laporan.txt", "stored": "3b52….vlt", "size": 1480,
     "sha256": "9f94bfd9…", "mtime": 1764000000}
  ]
}
```

Karena manifest ikut terenkripsi, jumlah file dan namanya tidak bisa
dibaca tanpa password — beda dengan ZIP berpassword, yang namanya tetap
terbaca.

---

## Aturan keselamatan yang dipegang kode ini

1. **Bukti dulu, hapus belakangan.** Setiap file dienkripsi ke `.tmp`,
   lalu langsung didekripsi ulang dan dibandingkan hash-nya. Kalau beda
   satu byte, seluruh proses dibatalkan.
2. **Tulisan atomik.** Semua lewat `.tmp` lalu `os.replace`.
3. **Error = tidak ada yang berubah.** Semua `.tmp` dibersihkan, plaintext
   tetap utuh. Password salah → folder tidak tersentuh.
4. **Manifest ditulis paling akhir.** Selama manifest belum ada, folder
   dianggap belum terkunci.
5. **Path dari manifest divalidasi.** Nama absolut, `..`, dan path yang
   keluar dari folder vault ditolak (`safe_join`).
6. **Password tidak lewat argumen CLI.** Pakai `getpass`, jadi tidak
   muncul di riwayat shell maupun daftar proses.

---

## Hasil pengujian

`python -m unittest -v test_crypto` → **20 uji, semua lulus.**

| Uji | Yang dibuktikan |
|---|---|
| round-trip identik | isi file kembali sama persis |
| password salah ditolak | gagal bersih, bukan output sampah |
| file kosong | 0 byte tetap bisa bolak-balik |
| satu byte diubah | tag GCM gagal → `AuthError` |
| header diubah | gagal (header ikut diautentikasi) |
| dua kali enkripsi | hasil selalu berbeda (salt & nonce baru) |
| nama file terikat data | file tidak bisa ditukar posisi |
| bukan container | file asing ditolak rapi |
| kompresi | teks berulang mengecil |
| lock → unlock | seluruh folder kembali identik |
| unlock password salah | isi folder tidak berubah sama sekali |
| path traversal | `../`, `/etc/passwd`, `..\windows` ditolak |
| lock dua kali | ditolak, tidak merusak |
| parameter KDF ekstrem | `log2(N)=30` ditolak <1 detik, proses tidak hang |
| parameter KDF di luar batas | `r=0`, `p=0`, `log2(N)=9` ditolak |
| mtime dikembalikan | tanggal file utuh setelah unlock |
| lock gagal di tengah | tidak meninggalkan `.vlt` yatim |
| manifest ganda | dua entry bernama sama ditolak |
| deteksi plaintext bocor | status menandai folder berisi `.vlt` + asli |

### Tiga lubang yang ditutup setelah review

1. **DoS lewat header file.** Header `.vlt` bisa diubah siapa pun. Nilai
   `log2(N)=30` membuat scrypt meminta memori 128 × 2³⁰ × r byte — proses
   menggantung atau kehabisan memori, bukan gagal bersih. Sekarang
   `validate_scrypt_params()` menolak parameter di luar batas
   (`log2 N` 10–20, `r` 1–32, `p` 1–16, memori ≤ 1 GiB) **sebelum** KDF
   dijalankan.
2. **`.vlt` yatim kalau lock gagal.** Dulu file `.vlt` dipindahkan sebelum
   manifest ditulis; kalau penulisan manifest gagal, folder berisi `.vlt`
   tanpa manifest, dan `lock` berikutnya membuat ciphertext ganda.
   Sekarang seluruh `.vlt` yang sudah dipindahkan dihapus lagi saat gagal.
3. **Klaim "terkunci" padahal plaintext masih ada.** Dulu kegagalan
   `unlink` hanya jadi baris peringatan di log. Sekarang dikumpulkan di
   `hasil["gagal_hapus"]`, ditampilkan sebagai peringatan besar, dan
   `status` memberi tanda `bocor` kalau folder berisi `.vlt` **dan** file
   asli sekaligus.

Contoh keluaran `demo.py`:

```
LANGKAH 7 — Efek kompresi per file (jujur, apa adanya)
   File                           Asli   Dalam .vlt  Keterangan
   catatan.txt                      35           98  sedikit membesar
   gambar.png                   10,240       10,303  sedikit membesar
   laporan.txt                   1,480          123  mengecil
   foto/screenshot.png          20,480       20,543  sedikit membesar

HASIL AKHIR: SEMUA FILE KEMBALI IDENTIK ✅
```

---

## Kompatibilitas dengan modul lain di proyek

Sudah diuji dengan menaruh file modul ini **satu folder** bersama `stega.py`,
`evaluasi.py`, `tes_cloud_drive.py`, dan `automatic_screenshot.py`:

| Yang diuji | Hasil |
|---|---|
| Bentrok nama file | tidak ada |
| Import semua modul berdampingan | OK |
| 20 uji otomatis di folder gabungan | lulus semua |
| `stega.py` embed/extract | OK, pesan kembali utuh |
| `vault` lock/unlock di folder yang sama | OK, isi kembali identik |
| Rantai stego → enkripsi → dekripsi → extract | OK, pesan tetap terbaca |

Dua hal yang perlu diperhatikan kalau modul ini digabung:

1. **Jangan menamai file dependensi `requirements.txt`.** Di proyek sudah ada
   `requirements.txt` milik kelompok; file ini sengaja dinamai
   `requirements-enkripsi.txt`. Kalau tertimpa, `numpy` hilang dan
   `stega.py` / `evaluasi.py` langsung gagal diimpor.
2. **Taruh semua `.py` di satu folder, jangan dijadikan subpackage.**
   `vault.py` memakai `import crypto_core` (flat), sama seperti `stega.py`
   yang `from evaluasi import ...`. Diimpor sebagai `enkripsi.vault` dari
   folder induk akan gagal dengan `ModuleNotFoundError`.

---

## Keterbatasan (tulis di PPT, jangan disembunyikan)

| Aspek | Vault ini | VeraCrypt |
|---|---|---|
| Unit perlindungan | per file | per volume/disk |
| Nama file | tersembunyi (di manifest terenkripsi) | tersembunyi |
| Jumlah & ukuran file | **terlihat** | samar (ukuran volume) |
| Mode cipher | GCM (AEAD, ada autentikasi) | XTS (tanpa autentikasi) |
| Perlu driver/mount | tidak | ya (driver kernel) |
| Menyembunyikan *adanya* data | tidak | ya (volume tersembunyi) |
| Penghapusan aman (wipe) | belum ada | ya |

Catatan penting soal wipe: menimpa file lalu menghapusnya **tidak**
menjamin data hilang di SSD, karena TRIM dan wear-leveling. Itu salah satu
alasan VeraCrypt memakai enkripsi seluruh disk, bukan per file.

---

## Yang belum ada (future work)

- `change-password` (ganti password tanpa membuka semua file)
- Wipe/overwrite sebelum hapus plaintext
- Streaming untuk file besar (sekarang seluruh file dibaca ke memori)
- Chunked AEAD agar bisa lanjut kalau proses terputus di tengah file besar
- Integrasi langsung ke `tes_cloud_drive.py` (upload hasil `.vlt`)

---

## Integrasi ke proyek kelompok

Alur proyek: screenshot → folder → upload Drive.

```
automatic_screenshot.py  →  C:\Vault\inbox\*.png
vault.py lock            →  *.png  →  *.vlt
tes_cloud_drive.py       →  upload ke Drive per-PC
```

Catatan: `tes_cloud_drive.py` hanya mengizinkan `.jpg/.jpeg/.png`
(`EKSTENSI_DIIZINKAN`). Dua pilihan:

- **A.** Simpan ciphertext dengan ekstensi `.png` → nol perubahan di file
  Galih, dan jadi bahan slide: "file terlihat seperti gambar, isinya
  ciphertext".
- **B.** Tambahkan `.vlt` ke tuple `EKSTENSI_DIIZINKAN`.

---

## Etika

Modul ini enkripsi yang bisa dibalik (ada password), dijalankan di
perangkat sendiri, untuk praktikum. Ransomware adalah kebalikannya:
tidak bisa dibalik, dan berjalan tanpa izin pemilik perangkat.
Selalu demo di folder salinan, dan sertakan bab deteksi/mitigasi.
