"""
test_crypto.py — Uji otomatis. Jalankan:  python -m unittest -v test_crypto
"""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import crypto_core as cc
import vault


class TestCryptoCore(unittest.TestCase):
    def test_round_trip_identik(self):
        data = b"laporan rahasia kelompok 3" * 100
        blob = cc.encrypt_blob(data, "Stego2026!Aman")
        self.assertEqual(cc.decrypt_blob(blob, "Stego2026!Aman"), data)

    def test_password_salah_ditolak(self):
        blob = cc.encrypt_blob(b"rahasia", "benar")
        with self.assertRaises(cc.AuthError):
            cc.decrypt_blob(blob, "salah")

    def test_file_kosong(self):
        blob = cc.encrypt_blob(b"", "pw")
        self.assertEqual(cc.decrypt_blob(blob, "pw"), b"")

    def test_satu_byte_diubah_gagal(self):
        blob = bytearray(cc.encrypt_blob(b"data penting", "pw"))
        blob[-1] ^= 0x01                      # rusak satu bit di tag
        with self.assertRaises(cc.AuthError):
            cc.decrypt_blob(bytes(blob), "pw")

    def test_header_diubah_gagal(self):
        blob = bytearray(cc.encrypt_blob(b"data penting", "pw"))
        blob[5] ^= 0xFF                       # ubah field flags
        with self.assertRaises((cc.AuthError, cc.FormatError)):
            cc.decrypt_blob(bytes(blob), "pw")

    def test_dua_kali_enkripsi_hasil_beda(self):
        a = cc.encrypt_blob(b"sama", "pw")
        b = cc.encrypt_blob(b"sama", "pw")
        self.assertNotEqual(a, b)             # salt & nonce baru tiap kali

    def test_nama_file_terikat_ke_data(self):
        blob = cc.encrypt_blob(b"isi", "pw", stored_name="aaa.vlt")
        with self.assertRaises(cc.AuthError):
            cc.decrypt_blob(blob, "pw", stored_name="bbb.vlt")

    def test_bukan_container(self):
        with self.assertRaises(cc.FormatError):
            cc.decrypt_blob(b"file biasa saja", "pw")

    def test_kompresi_mengecilkan_teks_berulang(self):
        data = b"A" * 50000
        blob = cc.encrypt_blob(data, "pw")
        self.assertLess(len(blob), len(data))
        self.assertEqual(cc.decrypt_blob(blob, "pw"), data)

    # --- parameter KDF dari header tidak boleh dipercaya ---
    def test_parameter_kdf_ekstrem_ditolak(self):
        """File dengan log2(N)=30 harus DITOLAK, bukan membuat proses hang.

        Header bisa dibuat siapa saja. Tanpa validasi, scrypt diminta
        mengalokasikan 128 * 2**30 * r byte dan proses menggantung.
        """
        import struct, time

        blob = bytearray(cc.encrypt_blob(b"isi", "pw"))
        blob[24] = 30          # log2_n
        blob[25] = 8           # r
        blob[26] = 1           # p

        t0 = time.time()
        with self.assertRaises(cc.FormatError):
            cc.decrypt_blob(bytes(blob), "pw")
        self.assertLess(time.time() - t0, 1.0, "validasi harus gagal cepat")

    def test_parameter_kdf_terlalu_kecil_ditolak(self):
        blob = bytearray(cc.encrypt_blob(b"isi", "pw"))
        blob[24] = 1           # log2_n=1 -> N=2, tidak ada gunanya
        with self.assertRaises(cc.FormatError):
            cc.decrypt_blob(bytes(blob), "pw")

    def test_validate_scrypt_params_langsung(self):
        for log2_n, r, p in [(9, 8, 1), (21, 8, 1), (14, 0, 1), (14, 8, 0), (14, 64, 1)]:
            with self.assertRaises(cc.FormatError, msg=f"{log2_n}/{r}/{p}"):
                cc.validate_scrypt_params(log2_n, r, p)
        cc.validate_scrypt_params(14, 8, 1)   # default tetap lolos


class TestVaultFolder(unittest.TestCase):
    def _buat_folder(self, root: Path):
        (root / "dokumen.txt").write_text("isi dokumen", encoding="utf-8")
        (root / "foto.jpg").write_bytes(os.urandom(2048))
        sub = root / "sub"
        sub.mkdir()
        (sub / "catatan.md").write_text("# catatan", encoding="utf-8")
        (sub / "kosong.bin").write_bytes(b"")
        (root / "emoji 😀 ünïcode.txt").write_text("nama aneh", encoding="utf-8")

    def test_lock_unlock_kembali_identik(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "rahasia"
            root.mkdir()
            self._buat_folder(root)
            sebelum = {p: vault.sha256_file(p) for p in root.rglob("*") if p.is_file()}

            hasil = vault.lock_folder(root, "pw-uji", log=lambda *_: None)
            self.assertEqual(hasil["jumlah"], len(sebelum))
            self.assertTrue((root / vault.MANIFEST_NAME).exists())
            sisa = [
                p
                for p in root.rglob("*")
                if p.is_file() and p.name != vault.MANIFEST_NAME
            ]
            self.assertTrue(sisa and all(p.name.endswith(".vlt") for p in sisa))

            vault.unlock_folder(root, "pw-uji", log=lambda *_: None)
            sesudah = {p: vault.sha256_file(p) for p in root.rglob("*") if p.is_file()}
            self.assertEqual(sebelum, sesudah)

    def test_unlock_password_salah_folder_utuh(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "rahasia"
            root.mkdir()
            self._buat_folder(root)
            vault.lock_folder(root, "pw-benar", log=lambda *_: None)
            isi_sebelum = sorted(p.name for p in root.rglob("*"))

            with self.assertRaises(cc.AuthError):
                vault.unlock_folder(root, "pw-salah", log=lambda *_: None)

            isi_sesudah = sorted(p.name for p in root.rglob("*"))
            self.assertEqual(isi_sebelum, isi_sesudah)

    def test_path_traversal_ditolak(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "rahasia"
            root.mkdir()
            for jahat in ["../luar.txt", "/etc/passwd", "..\\windows\\x.txt", "a/../../b"]:
                with self.assertRaises(vault.VaultError, msg=jahat):
                    vault.safe_join(root, jahat)

    def test_lock_dua_kali_ditolak(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "rahasia"
            root.mkdir()
            self._buat_folder(root)
            vault.lock_folder(root, "pw", log=lambda *_: None)
            with self.assertRaises(vault.VaultError):
                vault.lock_folder(root, "pw", log=lambda *_: None)

    # --- integritas proses lock/unlock ---
    def test_mtime_dikembalikan(self):
        """Waktu modifikasi asli harus kembali setelah unlock."""
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "rahasia"
            root.mkdir()
            f = root / "lama.txt"
            f.write_text("isi", encoding="utf-8")
            os.utime(f, (1_600_000_000, 1_600_000_000))

            vault.lock_folder(root, "pw", log=lambda *_: None)
            vault.unlock_folder(root, "pw", log=lambda *_: None)

            self.assertEqual(int(f.stat().st_mtime), 1_600_000_000)

    def test_lock_gagal_tidak_meninggalkan_vlt_yatim(self):
        """Kalau enkripsi gagal di tengah jalan, tidak boleh ada .vlt sisa.

        Tanpa pembersihan, folder berisi .vlt yatim + plaintext, dan
        'lock' berikutnya menghasilkan ciphertext ganda.
        """
        asli = cc.encrypt_blob
        panggilan = {"n": 0}

        def gagal_di_file_kedua(*args, **kwargs):
            panggilan["n"] += 1
            if panggilan["n"] == 2:
                raise RuntimeError("gagal buatan")
            return asli(*args, **kwargs)

        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "rahasia"
            root.mkdir()
            self._buat_folder(root)
            sebelum = sorted(p.name for p in root.rglob("*") if p.is_file())

            cc.encrypt_blob = gagal_di_file_kedua
            try:
                with self.assertRaises(RuntimeError):
                    vault.lock_folder(root, "pw", log=lambda *_: None)
            finally:
                cc.encrypt_blob = asli

            sisa = sorted(p.name for p in root.rglob("*") if p.is_file())
            self.assertEqual(sebelum, sisa, "tidak boleh ada file sisa")
            self.assertFalse((root / vault.MANIFEST_NAME).exists())

    def test_status_deteksi_plaintext_bocor(self):
        """Folder dengan .vlt + manifest + plaintext harus ditandai 'bocor'."""
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "rahasia"
            root.mkdir()
            (root / "a.txt").write_text("isi", encoding="utf-8")
            vault.lock_folder(root, "pw", log=lambda *_: None)
            self.assertFalse(vault.status_folder(root)["bocor"])

            # Tiru kondisi gagal-hapus: plaintext muncul lagi
            (root / "a.txt").write_text("isi", encoding="utf-8")
            self.assertTrue(vault.status_folder(root)["bocor"])

    def test_manifest_ganda_ditolak(self):
        """Manifest dengan nama file ganda harus ditolak saat unlock."""
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "rahasia"
            root.mkdir()
            (root / "a.txt").write_text("isi", encoding="utf-8")
            vault.lock_folder(root, "pw", log=lambda *_: None)

            # Ganti manifest dengan versi berisi dua entry bernama sama
            import json
            asli = vault.read_manifest(root, "pw")
            ganda = {"version": vault.MANIFEST_VERSION,
                     "entries": [asli["entries"][0], dict(asli["entries"][0])]}
            (root / vault.MANIFEST_NAME).write_bytes(
                cc.encrypt_blob(json.dumps(ganda).encode(), "pw",
                                stored_name=vault.MANIFEST_NAME,
                                info=cc.INFO_MANIFEST)
            )
            with self.assertRaises(vault.VaultError):
                vault.unlock_folder(root, "pw", log=lambda *_: None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
