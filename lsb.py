"""
Steganography GUI - LSB (Least Significant Bit) for PNG/BMP
- Nhúng (Embed) file bất kỳ (ảnh, zip, ...) vào ảnh bìa (cover).
- Trích xuất (Extract) file đã giấu ra lại.
- Tùy chọn mật khẩu: tạo keystream từ SHA-256 (không cần thư viện ngoài).

Giao diện: Tkinter (chuẩn Python). Xử lý ảnh: ưu tiên Pillow (PIL).
Nếu thiếu Pillow, script sẽ báo và hướng dẫn cài đặt: pip install pillow.

Lưu ý:
- Nên dùng ảnh bìa PNG/BMP (lossless). JPEG có thể làm hỏng dữ liệu do nén mất mát.
- Dung lượng nhúng ~ width * height * 3 bits (mỗi kênh màu 1 bit), ~ (W*H*3)/8 bytes, trừ phần header.
- Header định dạng: MAGIC(5 bytes) | VERSION(1 byte) | FLAGS(1 byte) | SALT(16 bytes) | LEN(4 bytes, big-endian) | SHA256(32 bytes) | DATA
  - MAGIC = b"STEG1"
  - VERSION = 1
  - FLAGS: bit0 (1) = encrypted with password; 0 = plain
  - SALT: 16 bytes ngẫu nhiên (dùng tạo keystream khi có mật khẩu), nếu không mã hóa vẫn ghi (0x00)
  - LEN: độ dài dữ liệu gốc (bytes)
  - SHA256: checksum dữ liệu gốc trước khi (hoặc sau khi) mã hóa? Ở đây checksum của plaintext để phát hiện sai mật khẩu.
"""
from __future__ import annotations

import os
import sys
import struct
import hashlib
import secrets
import math
import random
import tkinter as tk
import argparse
from tkinter import filedialog, messagebox
from pathlib import Path

# Thử import Pillow (PIL)
try:
    from PIL import Image
    PIL_AVAILABLE = True
except Exception:
    PIL_AVAILABLE = False

MAGIC = b"STEG1"
# Hỗ trợ các phiên bản header: V1 (cũ), V2 (có ext_len), V3 (thêm config)
CURRENT_VERSION = 3
HEADER_FMT_V1 = ">5sBBB16sI32s"  # MAGIC(5s), VERSION(1B), RESERVED(1B), FLAGS(1B), SALT(16s), LEN(4B), SHA256(32s)
HEADER_SIZE_V1 = struct.calcsize(HEADER_FMT_V1)
HEADER_FMT_V2 = ">5sBBB16sI32sB"  # + EXT_LEN(1B)
HEADER_SIZE_V2 = struct.calcsize(HEADER_FMT_V2)
HEADER_FMT_V3 = ">5sBBB16sI32sBB"  # + EXT_LEN(1B) + CONFIG(1B)
HEADER_SIZE_V3 = struct.calcsize(HEADER_FMT_V3)

FLAG_ENCRYPTED = 0x01
CONFIG_SCATTER = 0x01  # bit0: bật rải bit cho payload


def bytes_to_bits(data: bytes):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


def bits_to_bytes(bits_iter):
    out = bytearray()
    acc = 0
    count = 0
    for b in bits_iter:
        acc = (acc << 1) | (b & 1)
        count += 1
        if count == 8:
            out.append(acc)
            acc = 0
            count = 0
    if count != 0:
        # pad remaining bits with zeros on the right
        acc = acc << (8 - count)
        out.append(acc)
    return bytes(out)


def derive_keystream(length: int, password: str, salt: bytes) -> bytes:
    """Sinh keystream dùng SHA-256 (HMAC-ish) theo counter, không phụ thuộc lib ngoài.
    Đây không phải AES; chỉ là stream XOR đơn giản cho mục đích cơ bản.
    """
    if not password:
        return b"\x00" * length
    key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100_000, dklen=32)
    out = bytearray()
    counter = 0
    while len(out) < length:
        counter_bytes = struct.pack('>Q', counter)
        block = hashlib.sha256(key + salt + counter_bytes).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def xor_bytes(data: bytes, keystream: bytes) -> bytes:
    return bytes(d ^ k for d, k in zip(data, keystream))


def build_header_v2(data_plain: bytes, encrypted: bool, salt: bytes, ext_bytes: bytes, config: int = 0) -> bytes:
    flags = FLAG_ENCRYPTED if encrypted else 0
    checksum = hashlib.sha256(data_plain).digest()
    reserved = 0
    ext_len = min(len(ext_bytes), 63)  # giới hạn 63 bytes cho phần mở rộng
    if CURRENT_VERSION >= 3:
        return struct.pack(HEADER_FMT_V3, MAGIC, CURRENT_VERSION, reserved, flags, salt, len(data_plain), checksum, ext_len, config)
    else:
        return struct.pack(HEADER_FMT_V2, MAGIC, CURRENT_VERSION, reserved, flags, salt, len(data_plain), checksum, ext_len)


def parse_header_flexible(header_v2_bytes: bytes):
    # Luôn đọc theo V1 trước để biết version
    base = header_v2_bytes[:HEADER_SIZE_V1]
    magic, version, reserved, flags, salt, data_len, checksum = struct.unpack(HEADER_FMT_V1, base)
    if magic != MAGIC:
        raise ValueError("Ảnh không chứa dữ liệu hợp lệ (magic sai).")
    if version == 1:
        # V1: không có ext_len, không có ext_bytes
        return {
            'version': 1,
            'flags': flags,
            'salt': salt,
            'data_len': data_len,
            'checksum': checksum,
            'ext_len': 0,
            'header_size': HEADER_SIZE_V1,
            'config': 0,
        }
    elif version == 2:
        # V2: cần có thêm 1 byte ext_len ở cuối header V2
        hdr2 = header_v2_bytes[:HEADER_SIZE_V2]
        _, _, _, flags2, salt2, data_len2, checksum2, ext_len = struct.unpack(HEADER_FMT_V2, hdr2)
        return {
            'version': 2,
            'flags': flags2,
            'salt': salt2,
            'data_len': data_len2,
            'checksum': checksum2,
            'ext_len': ext_len,
            'header_size': HEADER_SIZE_V2,
            'config': 0,
        }
    elif version == 3:
        hdr3 = header_v2_bytes[:HEADER_SIZE_V3]
        _, _, _, flags3, salt3, data_len3, checksum3, ext_len, config = struct.unpack(HEADER_FMT_V3, hdr3)
        return {
            'version': 3,
            'flags': flags3,
            'salt': salt3,
            'data_len': data_len3,
            'checksum': checksum3,
            'ext_len': ext_len,
            'header_size': HEADER_SIZE_V3,
            'config': config,
        }
    else:
        raise ValueError(f"Phiên bản không hỗ trợ: {version}")


def capacity_bits(img) -> int:
    # dùng 3 LSB (R,G,B) mỗi pixel
    return img.width * img.height * 3


def read_image_pixels(image_path: str):
    if not PIL_AVAILABLE:
        raise RuntimeError("Thiếu Pillow. Vui lòng cài đặt: pip install pillow")
    img = Image.open(image_path)
    if img.mode not in ("RGB", "RGBA"):
        img = img.convert("RGBA") if 'A' in img.getbands() else img.convert("RGB")
    return img


def write_image_pixels(img, out_path: str):
    # Luôn lưu PNG để lossless
    img.save(out_path, format='PNG')


def ensure_cover_img_for_payload(cover_path: str, payload_len_bytes: int):
    """Đảm bảo ảnh bìa đủ lớn để chứa payload. Nếu không, tự động phóng to theo hệ số nguyên tối thiểu.
    Dùng nội suy NEAREST để không làm mờ ảnh và ổn định cho LSB.
    """
    img = read_image_pixels(cover_path)
    needed_bits = payload_len_bytes * 8
    pixels_needed = (needed_bits + 2) // 3  # mỗi pixel mang 3 bit
    base_pixels = img.width * img.height
    if pixels_needed <= base_pixels:
        return img
    # hệ số phóng tối thiểu theo diện tích
    scale = math.ceil(math.sqrt(pixels_needed / base_pixels))
    new_size = (img.width * scale, img.height * scale)
    return img.resize(new_size, Image.NEAREST)


def _bitpos_to_xyc(w: int, pos: int):
    pixel_index = pos // 3
    c = pos % 3  # 0:R,1:G,2:B
    y, x = divmod(pixel_index, w)
    return x, y, c


def _embed_bits(img, bits, start_index=0, order=None):
    w, h = img.size
    pixels = img.load()
    for i, bit in enumerate(bits):
        target = start_index + (order[i] if order else i)
        x, y, c = _bitpos_to_xyc(w, target)
        r, g, b = pixels[x, y][:3]
        if c == 0:
            r = (r & 0xFE) | (bit & 1)
        elif c == 1:
            g = (g & 0xFE) | (bit & 1)
        else:
            b = (b & 0xFE) | (bit & 1)
        if len(pixels[x, y]) == 4:
            a = pixels[x, y][3]
            pixels[x, y] = (r, g, b, a)
        else:
            pixels[x, y] = (r, g, b)


def _read_all_lsb_bits(img):
    w, h = img.size
    pixels = img.load()
    out = []
    for y in range(h):
        for x in range(w):
            r, g, b = pixels[x, y][:3]
            out.append(r & 1)
            out.append(g & 1)
            out.append(b & 1)
    return out


def _deterministic_permutation(n: int, salt: bytes):
    # Tạo thứ tự giả ngẫu nhiên ổn định dựa trên salt
    seed = int.from_bytes(hashlib.sha256(b"SCATTER" + salt).digest()[:8], 'big')
    rng = random.Random(seed)
    arr = list(range(n))
    rng.shuffle(arr)
    return arr


def embed_lsb_with_strategy(img, header: bytes, ext_bytes: bytes, payload: bytes, out_path: str, scatter: bool, salt: bytes):
    total_capacity_bits = capacity_bits(img)
    header_bits = len(header) * 8
    ext_bits = len(ext_bytes) * 8
    payload_bits = len(payload) * 8
    needed_bits = header_bits + ext_bits + payload_bits
    if needed_bits > total_capacity_bits:
        raise ValueError(f"Dung lượng không đủ sau khi resize. Cần {needed_bits} bits, có {total_capacity_bits} bits.")

    # Ghi header + ext tuần tự từ 0
    _embed_bits(img, list(bytes_to_bits(header)), start_index=0)
    _embed_bits(img, list(bytes_to_bits(ext_bytes)), start_index=header_bits)

    # Ghi payload tuần tự hoặc scatter trong đoạn [header_bits, header_bits+payload_bits)
    payload_bit_list = list(bytes_to_bits(payload))
    if scatter and payload_bits > 0:
        order = _deterministic_permutation(payload_bits, salt)
    else:
        order = None
    _embed_bits(img, payload_bit_list, start_index=header_bits + ext_bits, order=order)

    write_image_pixels(img, out_path)


def embed_lsb(cover_path: str, payload: bytes, out_path: str):
    img = read_image_pixels(cover_path)
    w, h = img.size
    pixels = img.load()

    total_capacity_bits = capacity_bits(img)
    needed_bits = len(payload) * 8
    if needed_bits > total_capacity_bits:
        raise ValueError(f"Dung lượng không đủ. Cần {needed_bits} bits, có {total_capacity_bits} bits. Hãy dùng ảnh bìa lớn hơn.")

    bit_iter = bytes_to_bits(payload)
    written = 0

    for y in range(h):
        for x in range(w):
            if written >= needed_bits:
                break
            r, g, b = pixels[x, y][:3]
            # thay 3 LSB lần lượt theo bit stream
            try:
                r = (r & 0xFE) | next(bit_iter)
                written += 1
            except StopIteration:
                pass
            try:
                g = (g & 0xFE) | next(bit_iter)
                written += 1
            except StopIteration:
                pass
            try:
                b = (b & 0xFE) | next(bit_iter)
                written += 1
            except StopIteration:
                pass

            if len(pixels[x, y]) == 4:
                a = pixels[x, y][3]
                pixels[x, y] = (r, g, b, a)
            else:
                pixels[x, y] = (r, g, b)
        if written >= needed_bits:
            break

    write_image_pixels(img, out_path)


def _read_bit_at(img, pos: int):
    w, h = img.size
    pixels = img.load()
    x, y, c = _bitpos_to_xyc(w, pos)
    r, g, b = pixels[x, y][:3]
    return (r & 1) if c == 0 else ((g & 1) if c == 1 else (b & 1))


def _read_bits(img, start_index: int, count: int, order=None):
    bits = []
    if order is None:
        for i in range(count):
            bits.append(_read_bit_at(img, start_index + i))
    else:
        for i in range(count):
            bits.append(_read_bit_at(img, start_index + order[i]))
    return bits


def _read_bytes(img, start_index: int, bit_count: int, order=None) -> bytes:
    bits = _read_bits(img, start_index, bit_count, order=order)
    return bits_to_bytes(bits)


def extract_lsb(stego_path: str, total_bits: int) -> bytes:
    img = read_image_pixels(stego_path)
    w, h = img.size
    pixels = img.load()

    bits = []
    for y in range(h):
        for x in range(w):
            r, g, b = pixels[x, y][:3]
            bits.append(r & 1)
            if len(bits) >= total_bits:
                return bits_to_bytes(bits)
            bits.append(g & 1)
            if len(bits) >= total_bits:
                return bits_to_bytes(bits)
            bits.append(b & 1)
            if len(bits) >= total_bits:
                return bits_to_bytes(bits)
    return bits_to_bytes(bits)


def estimate_max_bytes(img_path: str) -> int:
    img = read_image_pixels(img_path)
    cap = capacity_bits(img)
    return cap // 8


class App:
    def __init__(self, master: tk.Tk):
        self.master = master
        master.title("Steganography LSB - Embed/Extract")
        master.geometry("760x540")

        # Embed section
        frm_embed = tk.LabelFrame(master, text="Nhúng (Embed)")
        frm_embed.pack(fill=tk.BOTH, padx=10, pady=10)

        self.cover_path_var = tk.StringVar()
        self.secret_path_var = tk.StringVar()
        self.out_path_var = tk.StringVar()
        self.password_var = tk.StringVar()

        self._row(frm_embed, "Ảnh gốc (PNG/BMP)", self.cover_path_var, lambda: self.pick_file(self.cover_path_var, [
            ("Ảnh lossless", "*.png;*.bmp"), ("Tất cả", "*.*")]))
        self._row(frm_embed, "File cần giấu", self.secret_path_var, lambda: self.pick_file(self.secret_path_var, [("Tất cả", "*.*")]))
        self._row(frm_embed, "Lưu ảnh nhúng", self.out_path_var, lambda: self.save_file(self.out_path_var, defext=".png", filetypes=[("PNG", "*.png")]))

        row_pw = tk.Frame(frm_embed)
        row_pw.pack(fill=tk.X, pady=4)
        tk.Label(row_pw, text="Mật khẩu (tuỳ chọn)", width=20, anchor='w').pack(side=tk.LEFT)
        tk.Entry(row_pw, textvariable=self.password_var, show='*').pack(side=tk.LEFT, fill=tk.X, expand=True)

        # Scatter option
        self.scatter_var = tk.IntVar(value=0)
        row_sc = tk.Frame(frm_embed)
        row_sc.pack(fill=tk.X, pady=2)
        tk.Checkbutton(row_sc, text="Rải bit (ẩn kỹ hơn)", variable=self.scatter_var).pack(side=tk.LEFT)

        tk.Button(frm_embed, text="Nhúng", command=self.on_embed).pack(pady=6)

        # Extract section
        frm_extract = tk.LabelFrame(master, text="Trích xuất (Extract)")
        frm_extract.pack(fill=tk.BOTH, padx=10, pady=10)

        self.stego_path_var = tk.StringVar()
        self.save_extracted_var = tk.StringVar()
        self.password_extract_var = tk.StringVar()

        self._row(frm_extract, "Ảnh đã nhúng", self.stego_path_var, lambda: self.pick_file(self.stego_path_var, [("Ảnh", "*.png;*.bmp;*.jpg;*.jpeg"), ("Tất cả", "*.*")]))
        self._row(frm_extract, "Lưu file trích", self.save_extracted_var, lambda: self.save_file(self.save_extracted_var, defext=".zip", filetypes=[("ZIP", "*.zip"), ("Tệp", "*.*")]))

        row_pw2 = tk.Frame(frm_extract)
        row_pw2.pack(fill=tk.X, pady=4)
        tk.Label(row_pw2, text="Mật khẩu (nếu có)", width=20, anchor='w').pack(side=tk.LEFT)
        tk.Entry(row_pw2, textvariable=self.password_extract_var, show='*').pack(side=tk.LEFT, fill=tk.X, expand=True)

        tk.Button(frm_extract, text="Trích xuất", command=self.on_extract).pack(pady=6)

        # Hint
        lbl = tk.Label(master, text="Gợi ý: Dùng PNG/BMP làm ảnh bìa để tránh mất dữ liệu.")
        lbl.pack(pady=6)

        # Batch section
        frm_batch = tk.LabelFrame(master, text="Xử lý hàng loạt")
        frm_batch.pack(fill=tk.BOTH, padx=10, pady=10)
        tk.Button(frm_batch, text="Nhúng hàng loạt (1 ảnh bìa + nhiều tệp)", command=self.on_batch_embed).pack(side=tk.LEFT, padx=6, pady=6)
        tk.Button(frm_batch, text="Trích xuất hàng loạt (nhiều ảnh)", command=self.on_batch_extract).pack(side=tk.LEFT, padx=6, pady=6)

    def _row(self, parent, label, var, pick_cb):
        row = tk.Frame(parent)
        row.pack(fill=tk.X, pady=4)
        tk.Label(row, text=label, width=20, anchor='w').pack(side=tk.LEFT)
        tk.Entry(row, textvariable=var).pack(side=tk.LEFT, fill=tk.X, expand=True)
        tk.Button(row, text="...", width=4, command=pick_cb).pack(side=tk.LEFT, padx=4)

    def pick_file(self, var: tk.StringVar, filetypes):
        path = filedialog.askopenfilename(title="Chọn tệp", filetypes=filetypes)
        if path:
            var.set(path)

    def save_file(self, var: tk.StringVar, defext: str, filetypes):
        path = filedialog.asksaveasfilename(title="Lưu tệp", defaultextension=defext, filetypes=filetypes)
        if path:
            var.set(path)

    def pick_files(self, title: str, filetypes):
        return filedialog.askopenfilenames(title=title, filetypes=filetypes)

    def pick_dir(self, title: str):
        return filedialog.askdirectory(title=title)

    def on_embed(self):
        try:
            if not PIL_AVAILABLE:
                raise RuntimeError("Thiếu Pillow. Vui lòng cài đặt: pip install pillow")
            cover = self.cover_path_var.get().strip()
            secret = self.secret_path_var.get().strip()
            outimg = self.out_path_var.get().strip()
            password = self.password_var.get()

            if not cover or not os.path.isfile(cover):
                messagebox.showerror("Lỗi", "Chưa chọn ảnh bìa hợp lệ.")
                return
            if not secret or not os.path.isfile(secret):
                messagebox.showerror("Lỗi", "Chưa chọn file cần giấu.")
                return
            if not outimg:
                messagebox.showerror("Lỗi", "Chưa chọn nơi lưu ảnh nhúng.")
                return

            # Đọc dữ liệu cần giấu
            with open(secret, 'rb') as f:
                data_plain = f.read()

            salt = secrets.token_bytes(16)
            encrypted = bool(password)
            if encrypted:
                ks = derive_keystream(len(data_plain), password, salt)
                data_cipher = xor_bytes(data_plain, ks)
                payload_data = data_cipher
            else:
                payload_data = data_plain

            # Lưu phần mở rộng gốc (nếu có) để khi trích xuất tự động chọn đúng định dạng
            ext = os.path.splitext(secret)[1]
            try:
                ext_bytes = ext.encode('utf-8')[:63]
            except Exception:
                ext_bytes = b''

            scatter = bool(self.scatter_var.get())
            config = CONFIG_SCATTER if scatter else 0
            header = build_header_v2(data_plain=data_plain, encrypted=encrypted, salt=salt, ext_bytes=ext_bytes, config=config)

            # Tự động resize nếu cần rồi nhúng (header+ext tuần tự, payload theo chiến lược)
            total_len = len(header) + len(ext_bytes) + len(payload_data)
            img_cover = ensure_cover_img_for_payload(cover, total_len)
            embed_lsb_with_strategy(img_cover, header, ext_bytes, payload_data, outimg, scatter=scatter, salt=salt)
            messagebox.showinfo("Thành công", f"Đã nhúng {len(data_plain)} bytes vào ảnh. Lưu tại:\n{outimg}")
        except Exception as e:
            messagebox.showerror("Lỗi", str(e))

    def on_batch_embed(self):
        try:
            if not PIL_AVAILABLE:
                raise RuntimeError("Thiếu Pillow. Vui lòng cài đặt: pip install pillow")

            cover = filedialog.askopenfilename(title="Chọn Ảnh bìa (PNG/BMP)", filetypes=[("Ảnh lossless", "*.png;*.bmp"), ("Tất cả", "*.*")])
            if not cover:
                return
            secret_files = self.pick_files("Chọn nhiều tệp cần giấu", [("Tất cả", "*.*")])
            if not secret_files:
                return
            outdir = self.pick_dir("Chọn thư mục lưu ảnh đã nhúng")
            if not outdir:
                return
            password = self.password_var.get()

            ok, fail = 0, 0
            errors = []
            for secret in secret_files:
                try:
                    with open(secret, 'rb') as f:
                        data_plain = f.read()
                    salt = secrets.token_bytes(16)
                    encrypted = bool(password)
                    if encrypted:
                        ks = derive_keystream(len(data_plain), password, salt)
                        payload_data = xor_bytes(data_plain, ks)
                    else:
                        payload_data = data_plain

                    ext = os.path.splitext(secret)[1]
                    try:
                        ext_bytes = ext.encode('utf-8')[:63]
                    except Exception:
                        ext_bytes = b''

                    scatter = bool(self.scatter_var.get())
                    config = CONFIG_SCATTER if scatter else 0
                    header = build_header_v2(data_plain=data_plain, encrypted=encrypted, salt=salt, ext_bytes=ext_bytes, config=config)

                    # Auto-resize cho từng tệp và nhúng (header+ext tuần tự, payload theo chiến lược)
                    total_len = len(header) + len(ext_bytes) + len(payload_data)
                    img_cover = ensure_cover_img_for_payload(cover, total_len)
                    outname = f"{Path(secret).stem}_in_{Path(cover).stem}.png"
                    outpath = str(Path(outdir) / outname)
                    embed_lsb_with_strategy(img_cover, header, ext_bytes, payload_data, outpath, scatter=scatter, salt=salt)
                    ok += 1
                except Exception as ex:
                    fail += 1
                    errors.append(f"{os.path.basename(secret)}: {ex}")

            msg = f"Nhúng xong. Thành công: {ok}, Thất bại: {fail}."
            if errors:
                msg += "\n\nChi tiết lỗi:\n- " + "\n- ".join(errors[:10])
                if len(errors) > 10:
                    msg += f"\n... và {len(errors) - 10} lỗi khác"
            messagebox.showinfo("Hàng loạt - Nhúng", msg)
        except Exception as e:
            messagebox.showerror("Lỗi", str(e))

    def on_batch_extract(self):
        try:
            if not PIL_AVAILABLE:
                raise RuntimeError("Thiếu Pillow. Vui lòng cài đặt: pip install pillow")

            stegofiles = self.pick_files("Chọn nhiều ảnh đã nhúng", [("Ảnh", "*.png;*.bmp;*.jpg;*.jpeg"), ("Tất cả", "*.*")])
            if not stegofiles:
                return
            outdir = self.pick_dir("Chọn thư mục lưu tệp trích xuất")
            if not outdir:
                return
            password = self.password_extract_var.get()

            ok, fail = 0, 0
            errors = []
            for stego in stegofiles:
                try:
                    img = read_image_pixels(stego)
                    header_prefetch = _read_bytes(img, 0, HEADER_SIZE_V3 * 8)
                    meta = parse_header_flexible(header_prefetch[:HEADER_SIZE_V3])
                    flags = meta['flags']
                    salt = meta['salt']
                    data_len = meta['data_len']
                    checksum = meta['checksum']
                    ext_len = meta['ext_len']
                    header_size_effective = meta['header_size']
                    config = meta.get('config', 0)

                    header_bits = header_size_effective * 8
                    ext_bits = ext_len * 8
                    payload_bits = data_len * 8

                    ext_bytes = b''
                    if ext_len:
                        ext_bytes = _read_bytes(img, header_bits, ext_bits)

                    order = _deterministic_permutation(payload_bits, salt) if (config & CONFIG_SCATTER) and payload_bits > 0 else None
                    payload_data = _read_bytes(img, header_bits + ext_bits, payload_bits, order=order)

                    encrypted = bool(flags & FLAG_ENCRYPTED)
                    if encrypted:
                        if not password:
                            raise ValueError("Dữ liệu được mã hóa. Vui lòng nhập mật khẩu.")
                        ks = derive_keystream(data_len, password, salt)
                        data_plain = xor_bytes(payload_data, ks)
                    else:
                        data_plain = payload_data

                    if hashlib.sha256(data_plain).digest() != checksum:
                        raise ValueError("Sai mật khẩu hoặc dữ liệu hỏng (checksum không khớp).")

                    # Determine output path
                    base = Path(stego).stem
                    outpath = str(Path(outdir) / f"{base}.bin")
                    if ext_bytes:
                        saved_ext = ext_bytes.decode('utf-8', errors='ignore') or ''
                        if saved_ext:
                            outpath = str(Path(outdir) / f"{base}{saved_ext}")
                    else:
                        if data_plain.startswith(b"PK\x03\x04") or data_plain.startswith(b"PK\x05\x06"):
                            outpath = str(Path(outdir) / f"{base}.zip")

                    with open(outpath, 'wb') as f:
                        f.write(data_plain)
                    ok += 1
                except Exception as ex:
                    fail += 1
                    errors.append(f"{os.path.basename(stego)}: {ex}")

            msg = f"Trích xuất xong. Thành công: {ok}, Thất bại: {fail}."
            if errors:
                msg += "\n\nChi tiết lỗi:\n- " + "\n- ".join(errors[:10])
                if len(errors) > 10:
                    msg += f"\n... và {len(errors) - 10} lỗi khác"
            messagebox.showinfo("Hàng loạt - Trích xuất", msg)
        except Exception as e:
            messagebox.showerror("Lỗi", str(e))

    def on_extract(self):
        try:
            if not PIL_AVAILABLE:
                raise RuntimeError("Thiếu Pillow. Vui lòng cài đặt: pip install pillow")
            stego = self.stego_path_var.get().strip()
            outpath = self.save_extracted_var.get().strip()
            password = self.password_extract_var.get()

            if not stego or not os.path.isfile(stego):
                messagebox.showerror("Lỗi", "Chưa chọn ảnh đã nhúng hợp lệ.")
                return
            if not outpath:
                messagebox.showerror("Lỗi", "Chưa chọn nơi lưu tệp trích xuất.")
                return

            # Đọc ảnh và prefetch header tối đa V3
            img = read_image_pixels(stego)
            header_prefetch = _read_bytes(img, 0, HEADER_SIZE_V3 * 8)
            meta = parse_header_flexible(header_prefetch[:HEADER_SIZE_V3])
            flags = meta['flags']
            salt = meta['salt']
            data_len = meta['data_len']
            checksum = meta['checksum']
            ext_len = meta['ext_len']
            header_size_effective = meta['header_size']
            config = meta.get('config', 0)

            header_bits = header_size_effective * 8
            ext_bits = ext_len * 8
            payload_bits = data_len * 8

            # Đọc ext tuần tự
            ext_bytes = b''
            if ext_len:
                ext_bytes = _read_bytes(img, header_bits, ext_bits)

            # Đọc payload: scatter nếu có cờ
            order = _deterministic_permutation(payload_bits, salt) if (config & CONFIG_SCATTER) and payload_bits > 0 else None
            payload_data = _read_bytes(img, header_bits + ext_bits, payload_bits, order=order)

            encrypted = bool(flags & FLAG_ENCRYPTED)
            if encrypted:
                if not password:
                    raise ValueError("Dữ liệu được mã hóa. Vui lòng nhập mật khẩu.")
                ks = derive_keystream(data_len, password, salt)
                data_plain = xor_bytes(payload_data, ks)
            else:
                data_plain = payload_data

            # Kiểm tra checksum
            if hashlib.sha256(data_plain).digest() != checksum:
                raise ValueError("Sai mật khẩu hoặc dữ liệu hỏng (checksum không khớp).")

            # Ưu tiên dùng phần mở rộng được lưu trong header (V2)
            try:
                if ext_bytes:
                    saved_ext = ext_bytes.decode('utf-8', errors='ignore')
                    if saved_ext:
                        root_name, cur_ext = os.path.splitext(outpath)
                        if cur_ext.lower() != saved_ext.lower():
                            outpath = root_name + saved_ext
                else:
                    # Không có ext trong header (V1). Thử nhận diện ZIP.
                    if data_plain.startswith(b"PK\x03\x04") or data_plain.startswith(b"PK\x05\x06"):
                        root_name, ext = os.path.splitext(outpath)
                        if ext.lower() != ".zip":
                            outpath = root_name + ".zip"
            except Exception:
                pass

            with open(outpath, 'wb') as f:
                f.write(data_plain)
            messagebox.showinfo("Thành công", f"Đã trích xuất {data_len} bytes. Lưu tại:\n{outpath}")
        except Exception as e:
            messagebox.showerror("Lỗi", str(e))


def main():
    # Nếu có tham số dòng lệnh -> chạy CLI, ngược lại mở GUI
    if len(sys.argv) > 1:
        return cli_main()
    root = tk.Tk()
    App(root)
    root.mainloop()


def cli_main():
    parser = argparse.ArgumentParser(description="LSB Steganography GUI/CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # embed
    p_embed = sub.add_parser("embed", help="Nhúng tệp vào ảnh")
    p_embed.add_argument("--cover", required=True, help="Ảnh bìa (PNG/BMP)")
    p_embed.add_argument("--secret", required=True, help="Tệp cần giấu")
    p_embed.add_argument("--out", required=True, help="Ảnh đầu ra (PNG)")
    p_embed.add_argument("--password", default="", help="Mật khẩu (tùy chọn)")
    p_embed.add_argument("--scatter", action="store_true", help="Rải bit (ẩn kỹ hơn)")

    # extract
    p_extract = sub.add_parser("extract", help="Trích xuất tệp từ ảnh")
    p_extract.add_argument("--stego", required=True, help="Ảnh đã nhúng")
    p_extract.add_argument("--out", required=True, help="Đường dẫn lưu tệp trích xuất")
    p_extract.add_argument("--password", default="", help="Mật khẩu (nếu có)")

    # batch-embed
    p_bembed = sub.add_parser("batch-embed", help="Nhúng hàng loạt: 1 ảnh bìa + nhiều tệp")
    p_bembed.add_argument("--cover", required=True, help="Ảnh bìa (PNG/BMP)")
    p_bembed.add_argument("--secrets", required=True, nargs='+', help="Danh sách tệp cần giấu")
    p_bembed.add_argument("--outdir", required=True, help="Thư mục lưu ảnh đầu ra")
    p_bembed.add_argument("--password", default="", help="Mật khẩu (tùy chọn)")
    p_bembed.add_argument("--scatter", action="store_true", help="Rải bit (ẩn kỹ hơn)")

    # batch-extract
    p_bextract = sub.add_parser("batch-extract", help="Trích xuất hàng loạt")
    p_bextract.add_argument("--stegos", required=True, nargs='+', help="Danh sách ảnh đã nhúng")
    p_bextract.add_argument("--outdir", required=True, help="Thư mục lưu tệp trích xuất")
    p_bextract.add_argument("--password", default="", help="Mật khẩu (nếu có)")

    args = parser.parse_args()

    if args.cmd == "embed":
        if not PIL_AVAILABLE:
            print("Lỗi: thiếu Pillow. Vui lòng cài đặt: pip install pillow", file=sys.stderr)
            sys.exit(1)
        if not os.path.isfile(args.cover) or not os.path.isfile(args.secret):
            print("Lỗi: đường dẫn cover/secret không hợp lệ", file=sys.stderr)
            sys.exit(1)
        with open(args.secret, 'rb') as f:
            data_plain = f.read()
        salt = secrets.token_bytes(16)
        encrypted = bool(args.password)
        payload_data = xor_bytes(data_plain, derive_keystream(len(data_plain), args.password, salt)) if encrypted else data_plain
        ext = os.path.splitext(args.secret)[1]
        try:
            ext_bytes = ext.encode('utf-8')[:63]
        except Exception:
            ext_bytes = b''
        config = CONFIG_SCATTER if args.scatter else 0
        header = build_header_v2(data_plain=data_plain, encrypted=encrypted, salt=salt, ext_bytes=ext_bytes, config=config)
        total_len = len(header) + len(ext_bytes) + len(payload_data)
        img_cover = ensure_cover_img_for_payload(args.cover, total_len)
        embed_lsb_with_strategy(img_cover, header, ext_bytes, payload_data, args.out, scatter=args.scatter, salt=salt)
        print(f"Đã nhúng {len(data_plain)} bytes vào {args.out}")
        return 0

    if args.cmd == "extract":
        if not PIL_AVAILABLE:
            print("Lỗi: thiếu Pillow. Vui lòng cài đặt: pip install pillow", file=sys.stderr)
            sys.exit(1)
        if not os.path.isfile(args.stego):
            print("Lỗi: đường dẫn ảnh không hợp lệ", file=sys.stderr)
            sys.exit(1)
        img = read_image_pixels(args.stego)
        header_prefetch = _read_bytes(img, 0, HEADER_SIZE_V3 * 8)
        meta = parse_header_flexible(header_prefetch[:HEADER_SIZE_V3])
        flags = meta['flags']
        salt = meta['salt']
        data_len = meta['data_len']
        checksum = meta['checksum']
        ext_len = meta['ext_len']
        header_size_effective = meta['header_size']
        config = meta.get('config', 0)

        header_bits = header_size_effective * 8
        ext_bits = ext_len * 8
        payload_bits = data_len * 8
        ext_bytes = _read_bytes(img, header_bits, ext_bits) if ext_len else b''
        order = _deterministic_permutation(payload_bits, salt) if (config & CONFIG_SCATTER) and payload_bits > 0 else None
        payload_data = _read_bytes(img, header_bits + ext_bits, payload_bits, order=order)

        encrypted = bool(flags & FLAG_ENCRYPTED)
        data_plain = xor_bytes(payload_data, derive_keystream(data_len, args.password, salt)) if encrypted else payload_data
        if hashlib.sha256(data_plain).digest() != checksum:
            print("Lỗi: sai mật khẩu hoặc dữ liệu hỏng (checksum không khớp).", file=sys.stderr)
            sys.exit(2)

        # Gợi ý đuôi
        outpath = args.out
        try:
            if ext_bytes:
                saved_ext = ext_bytes.decode('utf-8', errors='ignore')
                root, cur = os.path.splitext(outpath)
                if saved_ext and cur.lower() != saved_ext.lower():
                    outpath = root + saved_ext
            else:
                if data_plain.startswith(b"PK\x03\x04") or data_plain.startswith(b"PK\x05\x06"):
                    root, extc = os.path.splitext(outpath)
                    if extc.lower() != ".zip":
                        outpath = root + ".zip"
        except Exception:
            pass

        with open(outpath, 'wb') as f:
            f.write(data_plain)
        print(f"Đã trích xuất {data_len} bytes ra {outpath}")
        return 0

    if args.cmd == "batch-embed":
        if not PIL_AVAILABLE:
            print("Lỗi: thiếu Pillow. Vui lòng cài đặt: pip install pillow", file=sys.stderr)
            sys.exit(1)
        cover = args.cover
        secrets_list = args.secrets
        outdir = args.outdir
        os.makedirs(outdir, exist_ok=True)
        ok = fail = 0
        for sec in secrets_list:
            try:
                with open(sec, 'rb') as f:
                    data_plain = f.read()
                salt = secrets.token_bytes(16)
                encrypted = bool(args.password)
                payload_data = xor_bytes(data_plain, derive_keystream(len(data_plain), args.password, salt)) if encrypted else data_plain
                ext = os.path.splitext(sec)[1]
                try:
                    ext_bytes = ext.encode('utf-8')[:63]
                except Exception:
                    ext_bytes = b''
                config = CONFIG_SCATTER if args.scatter else 0
                header = build_header_v2(data_plain=data_plain, encrypted=encrypted, salt=salt, ext_bytes=ext_bytes, config=config)
                total_len = len(header) + len(ext_bytes) + len(payload_data)
                img_cover = ensure_cover_img_for_payload(cover, total_len)
                outname = f"{Path(sec).stem}_in_{Path(cover).stem}.png"
                outpath = str(Path(outdir) / outname)
                embed_lsb_with_strategy(img_cover, header, ext_bytes, payload_data, outpath, scatter=args.scatter, salt=salt)
                ok += 1
            except Exception as e:
                print(f"[FAIL] {sec}: {e}", file=sys.stderr)
                fail += 1
        print(f"Batch-embed xong. OK={ok}, FAIL={fail}")
        return 0

    if args.cmd == "batch-extract":
        if not PIL_AVAILABLE:
            print("Lỗi: thiếu Pillow. Vui lòng cài đặt: pip install pillow", file=sys.stderr)
            sys.exit(1)
        os.makedirs(args.outdir, exist_ok=True)
        ok = fail = 0
        for st in args.stegos:
            try:
                img = read_image_pixels(st)
                header_prefetch = _read_bytes(img, 0, HEADER_SIZE_V3 * 8)
                meta = parse_header_flexible(header_prefetch[:HEADER_SIZE_V3])
                flags = meta['flags']
                salt = meta['salt']
                data_len = meta['data_len']
                checksum = meta['checksum']
                ext_len = meta['ext_len']
                header_size_effective = meta['header_size']
                config = meta.get('config', 0)
                header_bits = header_size_effective * 8
                ext_bits = ext_len * 8
                payload_bits = data_len * 8
                ext_bytes = _read_bytes(img, header_bits, ext_bits) if ext_len else b''
                order = _deterministic_permutation(payload_bits, salt) if (config & CONFIG_SCATTER) and payload_bits > 0 else None
                payload_data = _read_bytes(img, header_bits + ext_bits, payload_bits, order=order)
                encrypted = bool(flags & FLAG_ENCRYPTED)
                data_plain = xor_bytes(payload_data, derive_keystream(data_len, args.password, salt)) if encrypted else payload_data
                if hashlib.sha256(data_plain).digest() != checksum:
                    raise ValueError("Sai mật khẩu hoặc dữ liệu hỏng (checksum không khớp)")
                base = Path(st).stem
                outpath = str(Path(args.outdir) / f"{base}.bin")
                if ext_bytes:
                    saved_ext = ext_bytes.decode('utf-8', errors='ignore') or ''
                    if saved_ext:
                        outpath = str(Path(args.outdir) / f"{base}{saved_ext}")
                else:
                    if data_plain.startswith(b"PK\x03\x04") or data_plain.startswith(b"PK\x05\x06"):
                        outpath = str(Path(args.outdir) / f"{base}.zip")
                with open(outpath, 'wb') as f:
                    f.write(data_plain)
                ok += 1
            except Exception as e:
                print(f"[FAIL] {st}: {e}", file=sys.stderr)
                fail += 1
        print(f"Batch-extract xong. OK={ok}, FAIL={fail}")
        return 0

    return 0


if __name__ == '__main__':
    main()