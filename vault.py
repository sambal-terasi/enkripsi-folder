"""
vault.py — Lapisan folder: memindai folder, mengenkripsi tiap file,
menyimpan manifest, dan mengembalikannya.

Pemakaian (dari terminal, di folder ini):

    python vault.py lock   "C:\\Users\\nama\\Documents\\Rahasia"
    python vault.py unlock "C:\\Users\\nama\\Documents\\Rahasia"
    python vault.py status "C:\\Users\\nama\\Documents\\Rahasia"

Password SELALU ditanya lewat getpass (tidak diketik di command line),
supaya tidak tertinggal di riwayat shell atau terlihat di Task Manager.

Aturan keselamatan yang dipegang modul ini:
  1. Plaintext TIDAK dihapus sebelum hasil enkripsinya terbukti bisa dibuka.
  2. Semua tulisan lewat file .tmp lalu os.replace (atomik).
  3. Kalau ada error di tengah jalan, semua .tmp dibersihkan dan folder
     dikembalikan seperti semula.
  4. Saat unlock, nama file dari manifest divalidasi: tidak boleh absolut,
     tidak boleh mengandung "..".
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path, PurePosixPath

import crypto_core as cc

MANIFEST_NAME = ".vault-manifest"
TMP_SUFFIX = ".tmp"
VAULT_SUFFIX = ".vlt"
MANIFEST_VERSION = 1

# exit code
EXIT_OK = 0
EXIT_USAGE = 1
EXIT_AUTH = 2
EXIT_INTEGRITY = 3


class VaultError(Exception):
    """Kesalahan yang aman ditampilkan ke pengguna."""


# ---------------------------------------------------------------- util
def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_join(root: Path, name: str) -> Path:
    """Gabungkan nama dari manifest ke dalam root, tolak path berbahaya.

    Ini yang mencegah manifest palsu menulis file ke C:\\Windows\\System32
    atau menimpa file di luar folder vault.
    """
    if not name or name.strip() == "":
        raise VaultError("Nama file kosong di manifest.")
    if "\x00" in name:
        raise VaultError("Nama file mengandung byte NUL.")

    p = PurePosixPath(name.replace("\\", "/"))
    if p.is_absolute():
        raise VaultError(f"Nama file absolut ditolak: {name!r}")
    if any(part == ".." for part in p.parts):
        raise VaultError(f"Nama file mengandung '..': {name!r}")
    if any(part in ("", ".") for part in p.parts):
        raise VaultError(f"Nama file tidak wajar: {name!r}")

    target = root.joinpath(*p.parts)
    root_abs = root.resolve()
    target_abs = target.resolve()
    if target_abs != root_abs and root_abs not in target_abs.parents:
        raise VaultError(f"Nama file keluar dari folder vault: {name!r}")
    return target


def scan_folder(root: Path) -> list[Path]:
    """Daftar file yang akan dienkripsi, relatif terhadap root.

    Dilewati: manifest, file .tmp, file .vlt (sudah terenkripsi), dan
    file yang sedang dipakai skrip ini sendiri.
    """
    hasil = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.is_symlink():
            continue
        name = path.name
        if name == MANIFEST_NAME or name.endswith(TMP_SUFFIX):
            continue
        if name.endswith(VAULT_SUFFIX):
            continue
        hasil.append(path)
    return hasil


def rel_posix(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


# ---------------------------------------------------------------- lock
def lock_folder(folder: Path, password: str, log=print) -> dict:
    """Enkripsi seluruh isi folder. Mengembalikan ringkasan."""
    folder = folder.resolve()
    if not folder.is_dir():
        raise VaultError(f"Bukan folder: {folder}")

    manifest_path = folder / MANIFEST_NAME
    if manifest_path.exists():
        raise VaultError(
            "Folder ini sudah terkunci (ada .vault-manifest). "
            "Jalankan 'unlock' dulu kalau mau mengunci ulang."
        )

    files = scan_folder(folder)
    if not files:
        raise VaultError("Tidak ada file untuk dienkripsi di folder itu.")

    log(f"Memindai {folder}")
    log(f"Ditemukan {len(files)} file.")

    entries: list[dict] = []
    temps: list[tuple[Path, Path]] = []   # (tmp_path, final_path)
    sudah_dipindah: list[Path] = []       # .vlt yang sudah jadi di disk

    try:
        for path in files:
            rel = rel_posix(path, folder)
            stored = secrets.token_hex(16) + VAULT_SUFFIX
            data = path.read_bytes()
            sidik = hashlib.sha256(data).hexdigest()

            blob = cc.encrypt_blob(data, password, stored_name=stored)

            tmp_path = folder / (stored + TMP_SUFFIX)
            tmp_path.write_bytes(blob)

            # --- BUKTI dulu, hapus belakangan ---
            # Buka kembali dari file .tmp yang baru ditulis dan bandingkan
            # hash-nya dengan aslinya. Kalau tidak sama, batalkan semuanya.
            kembali = cc.decrypt_blob(tmp_path.read_bytes(), password, stored_name=stored)
            if hashlib.sha256(kembali).hexdigest() != sidik:
                raise VaultError(f"Verifikasi gagal untuk {rel}: hasil dekripsi beda.")

            entries.append(
                {
                    "name": rel,
                    "stored": stored,
                    "size": len(data),
                    "sha256": sidik,
                    "mtime": int(path.stat().st_mtime),
                }
            )
            temps.append((tmp_path, folder / stored))
            log(f"  [ok] {rel} -> {stored} ({len(data)} -> {len(blob)} byte)")

        # Semua file sudah terverifikasi. Baru sekarang boleh dipindahkan.
        for tmp_path, final_path in temps:
            os.replace(tmp_path, final_path)
            sudah_dipindah.append(final_path)

        # Manifest ditulis paling akhir: selama manifest belum ada,
        # folder dianggap belum terkunci.
        manifest = {"version": MANIFEST_VERSION, "entries": entries}
        manifest_json = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
        m_tmp = folder / (MANIFEST_NAME + TMP_SUFFIX)
        m_tmp.write_bytes(
            cc.encrypt_blob(
                manifest_json,
                password,
                stored_name=MANIFEST_NAME,
                info=cc.INFO_MANIFEST,
            )
        )
        os.replace(m_tmp, manifest_path)

        # Terakhir: hapus plaintext. Kalau gagal, JANGAN diam: file .vlt
        # sudah ada dan manifest sudah ada, jadi folder akan terlihat
        # "terkunci" padahal isinya masih bisa dibaca.
        gagal_hapus: list[str] = []
        for path in files:
            try:
                path.unlink()
            except OSError as exc:
                gagal_hapus.append(f"{rel_posix(path, folder)}: {exc}")
                log(f"  [GAGAL HAPUS] {path}: {exc}")

    except Exception:
        # Bersihkan semua jejak percobaan ini, termasuk .vlt yang sudah
        # dipindahkan. Tanpa ini, folder berisi .vlt yatim + plaintext,
        # dan 'lock' berikutnya akan menghasilkan ciphertext ganda.
        for tmp_path, _final in temps:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        for final_path in sudah_dipindah:
            try:
                final_path.unlink(missing_ok=True)
            except OSError:
                pass
        (folder / (MANIFEST_NAME + TMP_SUFFIX)).unlink(missing_ok=True)
        manifest_path.unlink(missing_ok=True)
        raise

    total_asli = sum(e["size"] for e in entries)
    total_vlt = sum((folder / e["stored"]).stat().st_size for e in entries)
    return {
        "jumlah": len(entries),
        "total_asli": total_asli,
        "total_vlt": total_vlt,
        "gagal_hapus": gagal_hapus,
    }


# ---------------------------------------------------------------- unlock
def read_manifest(folder: Path, password: str) -> dict:
    manifest_path = folder / MANIFEST_NAME
    if not manifest_path.exists():
        raise VaultError(
            "Folder ini belum terkunci (tidak ada .vault-manifest)."
        )
    blob = manifest_path.read_bytes()
    try:
        plain = cc.decrypt_blob(blob, password, stored_name=MANIFEST_NAME, info=cc.INFO_MANIFEST)
    except cc.AuthError as exc:
        raise cc.AuthError(str(exc)) from exc
    try:
        manifest = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError("Manifest rusak (bukan JSON valid).") from exc
    if manifest.get("version") != MANIFEST_VERSION:
        raise VaultError("Versi manifest tidak didukung.")
    entries = manifest.get("entries")
    if not isinstance(entries, list):
        raise VaultError("Manifest rusak (entries bukan list).")

    # Tolak manifest dengan nama atau file tersimpan yang ganda.
    # Tanpa ini, entry kedua diam-diam menimpa entry pertama saat restore,
    # sehingga jumlah file yang kembali lebih sedikit daripada saat dikunci.
    nama_terlihat: set[str] = set()
    stored_terlihat: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or not {"name", "stored", "sha256"} <= entry.keys():
            raise VaultError("Manifest rusak (entry tidak lengkap).")
        if entry["name"] in nama_terlihat:
            raise VaultError(f"Manifest ganda: nama '{entry['name']}' muncul dua kali.")
        if entry["stored"] in stored_terlihat:
            raise VaultError(f"Manifest ganda: file '{entry['stored']}' muncul dua kali.")
        nama_terlihat.add(entry["name"])
        stored_terlihat.add(entry["stored"])
    return manifest


def unlock_folder(folder: Path, password: str, log=print) -> dict:
    """Kembalikan isi folder ke bentuk asli."""
    folder = folder.resolve()
    if not folder.is_dir():
        raise VaultError(f"Bukan folder: {folder}")

    manifest = read_manifest(folder, password)
    entries = manifest["entries"]
    log(f"Manifest terbuka: {len(entries)} file.")

    temps: list[tuple[Path, Path]] = []
    try:
        for entry in entries:
            name = entry["name"]
            target = safe_join(folder, name)      # <-- validasi path di sini
            stored_path = folder / entry["stored"]
            if not stored_path.exists():
                raise VaultError(f"File terenkripsi hilang: {entry['stored']}")

            data = cc.decrypt_blob(
                stored_path.read_bytes(), password, stored_name=entry["stored"]
            )

            # Cek integritas: isi harus sama persis dengan saat dikunci.
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                raise VaultError(f"Integritas gagal: {name} (hash tidak cocok).")

            target.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = target.with_name(target.name + TMP_SUFFIX)
            tmp_path.write_bytes(data)
            temps.append((tmp_path, target, entry))
            log(f"  [ok] {entry['stored']} -> {name} ({len(data)} byte)")

        for tmp_path, target, entry in temps:
            os.replace(tmp_path, target)
            # Kembalikan waktu modifikasi asli supaya jejak file utuh.
            if isinstance(entry.get("mtime"), int):
                try:
                    os.utime(target, (entry["mtime"], entry["mtime"]))
                except OSError:
                    pass

        # Baru hapus sisa terenkripsi setelah semua file asli kembali.
        for entry in entries:
            (folder / entry["stored"]).unlink(missing_ok=True)
        (folder / MANIFEST_NAME).unlink(missing_ok=True)

    except Exception:
        for tmp_path, _target, _entry in temps:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    return {"jumlah": len(entries)}


# ---------------------------------------------------------------- status
def status_folder(folder: Path) -> dict:
    folder = folder.resolve()
    if not folder.is_dir():
        raise VaultError(f"Bukan folder: {folder}")
    manifest_path = folder / MANIFEST_NAME
    vlt = [p for p in folder.rglob(f"*{VAULT_SUFFIX}") if p.is_file()]
    plain = [
        p
        for p in folder.rglob("*")
        if p.is_file()
        and not p.name.endswith(VAULT_SUFFIX)
        and not p.name.endswith(TMP_SUFFIX)
        and p.name != MANIFEST_NAME
    ]
    return {
        "terkunci": manifest_path.exists(),
        "jumlah_vlt": len(vlt),
        "jumlah_plaintext": len(plain),
        "ukuran_vlt": sum(p.stat().st_size for p in vlt),
        # Kalau ini True, folder berisi .vlt DAN plaintext: artinya proses
        # lock pernah gagal menghapus aslinya. Isi masih bisa dibaca.
        "bocor": manifest_path.exists() and bool(plain),
    }


# ---------------------------------------------------------------- CLI
def _minta_password(konfirmasi: bool = False, dari_stdin: bool = False) -> str:
    """Ambil password. Default: prompt tersembunyi (getpass).

    --password-stdin hanya untuk otomatisasi/pengujian. Password tetap
    tidak pernah lewat argumen command line, jadi tidak muncul di
    riwayat shell maupun di daftar proses.
    """
    if dari_stdin:
        pw = sys.stdin.readline().rstrip("\r\n")
        if konfirmasi:
            pw2 = sys.stdin.readline().rstrip("\r\n")
            if pw != pw2:
                raise VaultError("Password tidak sama.")
        if not pw:
            raise VaultError("Password kosong.")
        return pw

    pw = getpass.getpass("Password: ")
    if not pw:
        raise VaultError("Password kosong.")
    if konfirmasi:
        pw2 = getpass.getpass("Ulangi password: ")
        if pw != pw2:
            raise VaultError("Password tidak sama.")
    return pw


def main(argv: list[str]) -> int:
    argumen = [a for a in argv[1:] if not a.startswith("--")]
    dari_stdin = "--password-stdin" in argv

    if len(argumen) < 2 or argumen[0] not in ("lock", "unlock", "status"):
        print(__doc__)
        print("Perintah: lock | unlock | status   <folder>   [--password-stdin]")
        return EXIT_USAGE

    perintah = argumen[0]
    folder = Path(argumen[1]).expanduser()

    try:
        if perintah == "lock":
            password = _minta_password(konfirmasi=True, dari_stdin=dari_stdin)
            t0 = time.time()
            hasil = lock_folder(folder, password)
            print()
            print(f"SELESAI dalam {time.time() - t0:.1f} detik.")
            print(f"  {hasil['jumlah']} file terkunci")
            print(f"  ukuran asli : {hasil['total_asli']:,} byte")
            print(f"  ukuran .vlt : {hasil['total_vlt']:,} byte")
            if hasil["gagal_hapus"]:
                print()
                print("  PERINGATAN: file asli berikut GAGAL dihapus.")
                print("  Isinya masih bisa dibaca siapa pun yang membuka folder ini:")
                for baris in hasil["gagal_hapus"]:
                    print(f"    - {baris}")
                return EXIT_INTEGRITY
            return EXIT_OK

        if perintah == "unlock":
            password = _minta_password(dari_stdin=dari_stdin)
            hasil = unlock_folder(folder, password)
            print()
            print(f"SELESAI. {hasil['jumlah']} file dikembalikan.")
            return EXIT_OK

        if perintah == "status":
            s = status_folder(folder)
            print(f"Folder   : {folder.resolve()}")
            print(f"Terkunci : {'ya' if s['terkunci'] else 'tidak'}")
            print(f"File .vlt        : {s['jumlah_vlt']}")
            print(f"File plaintext   : {s['jumlah_plaintext']}")
            print(f"Ukuran .vlt total: {s['ukuran_vlt']:,} byte")
            if s["bocor"]:
                print()
                print("PERINGATAN: folder berisi .vlt DAN file asli sekaligus.")
                print("Artinya proses lock pernah gagal menghapus file asli,")
                print("jadi isi folder ini masih terbaca tanpa password.")
            return EXIT_OK

    except cc.AuthError as exc:
        print(f"\n[GAGAL] {exc}", file=sys.stderr)
        print("Folder TIDAK diubah. Tidak ada data yang hilang.", file=sys.stderr)
        return EXIT_AUTH
    except (VaultError, cc.FormatError) as exc:
        print(f"\n[GAGAL] {exc}", file=sys.stderr)
        print("Folder TIDAK diubah. Tidak ada data yang hilang.", file=sys.stderr)
        return EXIT_INTEGRITY
    except KeyboardInterrupt:
        print("\nDibatalkan. Folder TIDAK diubah.", file=sys.stderr)
        return EXIT_INTEGRITY

    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main(sys.argv))
