"""
gui.py — Antarmuka sederhana (tkinter) untuk vault folder.

    python gui.py

Tiga tombol saja: Kunci, Buka, Status. Semua pesan muncul di kotak log
di bawah, bukan di popup, supaya bisa di-screenshot untuk PPT.
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import crypto_core as cc
import vault

JUDUL = "Vault Folder — Enkripsi AES-256-GCM"


class AplikasiVault(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(JUDUL)
        self.geometry("720x520")
        self.minsize(620, 440)

        self.antrean: queue.Queue[str] = queue.Queue()
        self.sibuk = False

        self._bangun_ui()
        self._pantau_antrean()

    # ------------------------------------------------------------ UI
    def _bangun_ui(self):
        pad = {"padx": 12, "pady": 6}

        bingkai = ttk.LabelFrame(self, text="Folder yang mau dikunci")
        bingkai.pack(fill="x", **pad)

        self.var_folder = tk.StringVar()
        ttk.Entry(bingkai, textvariable=self.var_folder).pack(
            side="left", fill="x", expand=True, padx=(10, 6), pady=10
        )
        ttk.Button(bingkai, text="Pilih…", command=self.pilih_folder).pack(
            side="right", padx=(0, 10), pady=10
        )

        bingkai2 = ttk.LabelFrame(self, text="Password")
        bingkai2.pack(fill="x", **pad)

        self.var_password = tk.StringVar()
        self.entry_pw = ttk.Entry(
            bingkai2, textvariable=self.var_password, show="•"
        )
        self.entry_pw.pack(side="left", fill="x", expand=True, padx=(10, 6), pady=10)

        self.var_tampil = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            bingkai2,
            text="tampilkan",
            variable=self.var_tampil,
            command=self._toggle_tampil,
        ).pack(side="right", padx=(0, 10))

        aksi = ttk.Frame(self)
        aksi.pack(fill="x", **pad)

        self.btn_kunci = ttk.Button(aksi, text="🔒 Kunci", command=self.aksi_kunci)
        self.btn_buka = ttk.Button(aksi, text="🔓 Buka", command=self.aksi_buka)
        self.btn_status = ttk.Button(aksi, text="ℹ Status", command=self.aksi_status)

        for b in (self.btn_kunci, self.btn_buka, self.btn_status):
            b.pack(side="left", padx=(0, 8), ipadx=10, ipady=4)

        self.progres = ttk.Progressbar(self, mode="indeterminate")
        self.progres.pack(fill="x", padx=12)

        log_frame = ttk.LabelFrame(self, text="Log")
        log_frame.pack(fill="both", expand=True, **pad)

        self.teks = tk.Text(log_frame, height=16, wrap="word", state="disabled")
        self.teks.pack(side="left", fill="both", expand=True, padx=(10, 0), pady=10)

        gulir = ttk.Scrollbar(log_frame, command=self.teks.yview)
        gulir.pack(side="right", fill="y", padx=(0, 10), pady=10)
        self.teks.configure(yscrollcommand=gulir.set)

        self.tulis("Siap. Pilih folder, isi password, lalu tekan Kunci atau Buka.")
        self.tulis("Selalu coba dulu di folder SALINAN, bukan folder asli.")

    def _toggle_tampil(self):
        self.entry_pw.configure(show="" if self.var_tampil.get() else "•")

    # ------------------------------------------------------------ util
    def tulis(self, pesan: str):
        self.teks.configure(state="normal")
        self.teks.insert("end", pesan + "\n")
        self.teks.see("end")
        self.teks.configure(state="disabled")

    def _pantau_antrean(self):
        try:
            while True:
                self.tulis(self.antrean.get_nowait())
        except queue.Empty:
            pass
        self.after(80, self._pantau_antrean)

    def _log_thread(self, pesan: str):
        self.antrean.put(pesan)

    def pilih_folder(self):
        folder = filedialog.askdirectory(title="Pilih folder")
        if folder:
            self.var_folder.set(folder)

    def _ambil(self, konfirmasi: bool = False) -> tuple[Path, str] | None:
        teks = self.var_folder.get().strip()
        if not teks:
            messagebox.showwarning(JUDUL, "Pilih folder dulu.")
            return None
        folder = Path(teks).expanduser()
        if not folder.is_dir():
            messagebox.showerror(JUDUL, f"Folder tidak ditemukan:\n{folder}")
            return None

        pw = self.var_password.get()
        if not pw:
            messagebox.showwarning(JUDUL, "Password masih kosong.")
            return None
        if konfirmasi:
            if len(pw) < 8:
                if not messagebox.askyesno(
                    JUDUL,
                    "Password kurang dari 8 karakter. Lanjutkan?",
                ):
                    return None
            if not messagebox.askyesno(
                JUDUL,
                "File asli akan DIGANTI dengan versi terenkripsi.\n"
                "Pastikan folder ini salinan, bukan satu-satunya tempat data.\n\n"
                "Lanjutkan mengunci?",
            ):
                return None
        return folder, pw

    def _jalankan(self, judul: str, fungsi):
        if self.sibuk:
            messagebox.showinfo(JUDUL, "Masih ada proses yang berjalan.")
            return
        self.sibuk = True
        for b in (self.btn_kunci, self.btn_buka, self.btn_status):
            b.state(["disabled"])
        self.progres.start(12)
        self.tulis("")
        self.tulis(f"=== {judul} ===")

        def pekerja():
            try:
                fungsi()
            except cc.AuthError as exc:
                self._log_thread(f"[GAGAL] {exc}")
                self._log_thread("Folder TIDAK diubah. Tidak ada data yang hilang.")
            except (vault.VaultError, cc.FormatError) as exc:
                self._log_thread(f"[GAGAL] {exc}")
                self._log_thread("Folder TIDAK diubah. Tidak ada data yang hilang.")
            except Exception as exc:                     # jaring pengaman
                self._log_thread(f"[ERROR TAK TERDUGA] {type(exc).__name__}: {exc}")
            finally:
                self.after(0, self._selesai)

        threading.Thread(target=pekerja, daemon=True).start()

    def _selesai(self):
        self.progres.stop()
        for b in (self.btn_kunci, self.btn_buka, self.btn_status):
            b.state(["!disabled"])
        self.sibuk = False

    # ------------------------------------------------------------ aksi
    def aksi_kunci(self):
        dipilih = self._ambil(konfirmasi=True)
        if not dipilih:
            return
        folder, pw = dipilih

        def kerja():
            hasil = vault.lock_folder(folder, pw, log=self._log_thread)
            self._log_thread("")
            self._log_thread(f"SELESAI. {hasil['jumlah']} file terkunci.")
            self._log_thread(f"Ukuran asli : {hasil['total_asli']:,} byte")
            self._log_thread(f"Ukuran .vlt : {hasil['total_vlt']:,} byte")
            if hasil["gagal_hapus"]:
                self._log_thread("")
                self._log_thread("PERINGATAN: file asli gagal dihapus,")
                self._log_thread("isinya masih bisa dibaca tanpa password:")
                for baris in hasil["gagal_hapus"]:
                    self._log_thread(f"  - {baris}")

        self._jalankan("MENGUNCI FOLDER", kerja)

    def aksi_buka(self):
        dipilih = self._ambil(konfirmasi=False)
        if not dipilih:
            return
        folder, pw = dipilih

        def kerja():
            hasil = vault.unlock_folder(folder, pw, log=self._log_thread)
            self._log_thread("")
            self._log_thread(f"SELESAI. {hasil['jumlah']} file dikembalikan.")

        self._jalankan("MEMBUKA FOLDER", kerja)

    def aksi_status(self):
        teks = self.var_folder.get().strip()
        if not teks:
            messagebox.showwarning(JUDUL, "Pilih folder dulu.")
            return
        folder = Path(teks).expanduser()

        def kerja():
            s = vault.status_folder(folder)
            self._log_thread(f"Folder           : {folder.resolve()}")
            self._log_thread(f"Terkunci         : {'ya' if s['terkunci'] else 'tidak'}")
            self._log_thread(f"File .vlt        : {s['jumlah_vlt']}")
            self._log_thread(f"File plaintext   : {s['jumlah_plaintext']}")
            self._log_thread(f"Ukuran .vlt total: {s['ukuran_vlt']:,} byte")
            if s["bocor"]:
                self._log_thread("")
                self._log_thread("PERINGATAN: folder berisi .vlt DAN file asli.")
                self._log_thread("Proses lock pernah gagal menghapus aslinya,")
                self._log_thread("jadi isi folder masih terbaca tanpa password.")

        self._jalankan("STATUS FOLDER", kerja)


if __name__ == "__main__":
    AplikasiVault().mainloop()
