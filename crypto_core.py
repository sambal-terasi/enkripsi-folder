"""
crypto_core.py — Inti kriptografi untuk vault folder.

Isi modul ini HANYA urusan bytes: menurunkan kunci dari password,
mengenkripsi, dan mendekripsi. Tidak ada operasi file/folder di sini.
Itu sengaja: bagian yang paling mudah salah (kripto) dipisah dari bagian
yang paling berbahaya (menghapus file).

Primitif yang dipakai:
  - scrypt  : password -> kunci 32 byte (memory-hard, lambat untuk penyerang)
  - HKDF    : memisahkan satu kunci induk menjadi kunci per-keperluan
  - AES-256-GCM : enkripsi + autentikasi sekaligus (AEAD)

Format container .vlt (47 byte header + ciphertext):

  Offset  Size  Field
  0       4     magic "GVLT"
  4       1     version (1)
  5       1     flags   (bit 0 = payload dikompres zlib)
  6       2     reserved (0)
  8       16    salt    (acak, baru tiap file)
  24      1     log2(N) scrypt
  25      1     r       scrypt
  26      1     p       scrypt
  27      12    nonce   (acak, baru tiap enkripsi)
  39      8     panjang plaintext asli (uint64 big-endian)
  47      ...   ciphertext + 16 byte tag GCM
"""

from __future__ import annotations

import os
import struct
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# ---------------------------------------------------------------- konstanta
MAGIC = b"GVLT"
VERSION = 1
HEADER_STRUCT = struct.Struct(">4sBBH16sBBB12sQ")  # 47 byte
HEADER_SIZE = HEADER_STRUCT.size

SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16

DEFAULT_LOG2_N = 14          # N = 2**14 = 16384  (memori ~16 MB per tebakan)
DEFAULT_R = 8
DEFAULT_P = 1

# Batas parameter scrypt yang diterima dari header file.
# Header berasal dari file yang bisa dibuat siapa pun, jadi WAJIB divalidasi:
# log2_n=30 akan meminta memori 128 * 2**30 * r byte dan membuat proses
# menggantung atau kehabisan memori. Itu DoS lewat file, bukan lewat password.
MIN_LOG2_N = 10
MAX_LOG2_N = 20              # 2**20 -> ~1 GB dengan r=8, sudah tidak masuk akal
MAX_R = 32
MAX_P = 16
MAX_KDF_MEMORY = 1 << 30     # 1 GiB, batas memori teoretis per penurunan kunci

FLAG_COMPRESSED = 0x01

# Label HKDF: satu password, tiga keperluan, tiga kunci berbeda.
INFO_DATA = b"gvlt/data/v1"
INFO_MANIFEST = b"gvlt/manifest/v1"


# ---------------------------------------------------------------- exception
class VaultCryptoError(Exception):
    """Induk semua error di modul ini."""


class AuthError(VaultCryptoError):
    """Password salah, atau data sudah diubah orang lain (tag GCM gagal)."""


class FormatError(VaultCryptoError):
    """File bukan container .vlt yang valid, atau headernya rusak."""


# ---------------------------------------------------------------- KDF
def validate_scrypt_params(log2_n: int, r: int, p: int) -> None:
    """Tolak parameter scrypt yang di luar batas wajar.

    Dipanggil setiap kali parameter datang dari luar (header file), supaya
    file yang dibuat penyerang tidak bisa memaksa proses menghabiskan
    memori atau menggantung.
    """
    if not (MIN_LOG2_N <= log2_n <= MAX_LOG2_N):
        raise FormatError(
            f"Parameter scrypt tidak wajar: log2(N)={log2_n} "
            f"(batas {MIN_LOG2_N}..{MAX_LOG2_N})."
        )
    if not (1 <= r <= MAX_R):
        raise FormatError(f"Parameter scrypt tidak wajar: r={r} (batas 1..{MAX_R}).")
    if not (1 <= p <= MAX_P):
        raise FormatError(f"Parameter scrypt tidak wajar: p={p} (batas 1..{MAX_P}).")
    perkiraan = 128 * (1 << log2_n) * r
    if perkiraan > MAX_KDF_MEMORY:
        raise FormatError(
            f"Parameter scrypt akan memakai ~{perkiraan / 2**20:.0f} MB memori, "
            "melebihi batas aman."
        )


def derive_master_key(
    password: str,
    salt: bytes,
    log2_n: int = DEFAULT_LOG2_N,
    r: int = DEFAULT_R,
    p: int = DEFAULT_P,
) -> bytes:
    """password + salt -> kunci induk 32 byte. Ini yang mahal (disengaja)."""
    if not password:
        raise ValueError("Password tidak boleh kosong.")
    if len(salt) != SALT_SIZE:
        raise ValueError(f"Salt harus {SALT_SIZE} byte.")
    validate_scrypt_params(log2_n, r, p)
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=1 << log2_n,
        r=r,
        p=p,
    )
    return kdf.derive(password.encode("utf-8"))


def derive_subkey(master: bytes, info: bytes) -> bytes:
    """Kunci induk -> kunci khusus (data / manifest).

    Kenapa tidak langsung pakai kunci induk? Karena satu kunci sebaiknya
    dipakai untuk satu keperluan saja. Kalau kunci yang sama mengunci data
    dan manifest, kebocoran di satu tempat ikut membuka tempat lain.
    """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(master)


# ---------------------------------------------------------------- header
def build_header(
    salt: bytes,
    nonce: bytes,
    log2_n: int,
    r: int,
    p: int,
    flags: int,
    plaintext_len: int,
) -> bytes:
    return HEADER_STRUCT.pack(
        MAGIC, VERSION, flags, 0, salt, log2_n, r, p, nonce, plaintext_len
    )


def parse_header(blob: bytes) -> dict:
    if len(blob) < HEADER_SIZE:
        raise FormatError("File terlalu kecil untuk jadi container .vlt.")
    (magic, version, flags, _reserved, salt, log2_n, r, p, nonce, plaintext_len) = (
        HEADER_STRUCT.unpack(blob[:HEADER_SIZE])
    )
    if magic != MAGIC:
        raise FormatError("Bukan file .vlt (magic tidak cocok).")
    if version != VERSION:
        raise FormatError(f"Versi container tidak didukung: {version}.")
    if len(blob) < HEADER_SIZE + TAG_SIZE:
        raise FormatError("Container terpotong (ciphertext/tag tidak lengkap).")
    # Validasi parameter KDF SEBELUM dipakai. Tanpa ini, file dengan
    # log2(N)=30 membuat proses menggantung / kehabisan memori.
    validate_scrypt_params(log2_n, r, p)
    return {
        "version": version,
        "flags": flags,
        "salt": salt,
        "log2_n": log2_n,
        "r": r,
        "p": p,
        "nonce": nonce,
        "plaintext_len": plaintext_len,
        "header_bytes": blob[:HEADER_SIZE],
        "ciphertext": blob[HEADER_SIZE:],
    }


def _aad(header_bytes: bytes, stored_name: str) -> bytes:
    """Associated data: header + nama file tersimpan.

    Fungsinya: kalau orang menukar isi dua file .vlt, atau mengubah
    flag/panjang di header, tag GCM tidak akan cocok dan dekripsi gagal.
    """
    return header_bytes + b"|" + stored_name.encode("utf-8")


# ---------------------------------------------------------------- enkripsi
def encrypt_blob(
    plaintext: bytes,
    password: str,
    stored_name: str = "",
    *,
    info: bytes = INFO_DATA,
    compress: bool = True,
    log2_n: int = DEFAULT_LOG2_N,
    r: int = DEFAULT_R,
    p: int = DEFAULT_P,
) -> bytes:
    """bytes -> container .vlt (bytes).

    Urutannya: kompres dulu, baru enkripsi. Terbalik tidak ada gunanya:
    ciphertext itu acak, jadi tidak bisa dipadatkan lagi.
    """
    original_len = len(plaintext)
    flags = 0
    payload = plaintext

    if compress and plaintext:
        squeezed = zlib.compress(plaintext, 6)
        if len(squeezed) < len(plaintext):
            payload = squeezed
            flags |= FLAG_COMPRESSED

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    header = build_header(salt, nonce, log2_n, r, p, flags, original_len)
    key = derive_subkey(
        derive_master_key(password, salt, log2_n, r, p), info
    )
    ciphertext = AESGCM(key).encrypt(nonce, payload, _aad(header, stored_name))
    return header + ciphertext


def decrypt_blob(
    blob: bytes,
    password: str,
    stored_name: str = "",
    *,
    info: bytes = INFO_DATA,
) -> bytes:
    """container .vlt -> bytes asli. Melempar AuthError kalau password salah."""
    h = parse_header(blob)

    key = derive_subkey(
        derive_master_key(password, h["salt"], h["log2_n"], h["r"], h["p"]),
        info,
    )
    try:
        payload = AESGCM(key).decrypt(
            h["nonce"], h["ciphertext"], _aad(h["header_bytes"], stored_name)
        )
    except InvalidTag as exc:
        raise AuthError(
            "Password salah, atau file sudah diubah (tag autentikasi gagal)."
        ) from exc

    if h["flags"] & FLAG_COMPRESSED:
        try:
            payload = zlib.decompress(payload)
        except zlib.error as exc:
            raise FormatError("Payload rusak (gagal dekompresi).") from exc

    if len(payload) != h["plaintext_len"]:
        raise FormatError(
            f"Panjang tidak cocok: header {h['plaintext_len']}, hasil {len(payload)}."
        )
    return payload


def is_container(blob: bytes) -> bool:
    """Cek cepat: apakah file ini kelihatan seperti container .vlt."""
    return len(blob) >= HEADER_SIZE and blob[:4] == MAGIC
