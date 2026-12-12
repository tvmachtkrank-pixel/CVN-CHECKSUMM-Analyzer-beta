#!/usr/bin/env python3
# MEDC17 CVN & Checksum Calculator
# Read-only diagnostic utility. No binary patching or signature modification.
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
import struct, zlib, hashlib, csv, shutil

BLOCK_NAMES = {
    0x10: "Startup Block", 0x20: "Tuning protection", 0x30: "Customer Block",
    0x40: "Application software #0", 0x50: "Application software #1",
    0x60: "Dataset #0", 0x70: "Dataset #1", 0x80: "Variant dataset",
    0x90: "Customer Tuning protection", 0xA0: "Application software #2",
    0xB0: "Application software #3", 0xC0: "Absolute constants #0",
    0xD0: "Emulation extension chip", 0xE0: "Customer specific",
    0xF0: "Ramloader", 0xF1: "Application Attestation"
}
CRC_TABLE = []
for i in range(256):
    c = i
    for _ in range(8):
        c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
    CRC_TABLE.append(c)

def u32(data, off):
    if off < 0 or off + 4 > len(data): raise ValueError("DWORD outside file")
    return struct.unpack_from("<I", data, off)[0]

def calc_bosch_crc(data, start, end, initial):
    # Source algorithm: little-endian DWORDs, bitwise CRC-32, inclusive end.
    if start < 0 or end >= len(data) or start > end:
        raise ValueError("Checksum region outside file")
    crc, pos = initial & 0xFFFFFFFF, start
    while pos + 3 <= end:
        d = u32(data, pos)
        pos += 4
        for _ in range(32):
            x = d ^ crc
            d >>= 1
            crc = ((crc >> 1) ^ 0xEDB88320) if (x & 1) else (crc >> 1)
    return crc & 0xFFFFFFFF

def calc_add32(data, start, end, initial):
    if start < 0 or end >= len(data) or start > end: raise ValueError("Checksum region outside file")
    value, pos = initial & 0xFFFFFFFF, start
    while pos + 3 <= end:
        value = (value + u32(data, pos)) & 0xFFFFFFFF
        pos += 4
    return value

def calc_add16(data, start, end, initial):
    if start < 0 or end >= len(data) or start > end: raise ValueError("Checksum region outside file")
    value, pos = initial & 0xFFFFFFFF, start
    while pos + 3 <= end:
        d = u32(data, pos)
        value = (value + (d & 0xFFFF) + (d >> 16)) & 0xFFFFFFFF
        pos += 4
    return value

def find_blocks(data):
    """Conservative scanner for plausible Bosch block headers."""
    blocks, pos = [], 0
    known = set(BLOCK_NAMES)
    while pos + 0x40 <= len(data):
        ident = u32(data, pos)
        ident_low = ident & 0xFF
        if ident_low in known and ident in known:
            size = u32(data, pos + 4)
            end_addr = u32(data, pos + 12)
            count = u32(data, pos + 0x2C)
            # Guard against false positives and malformed files.
            if 0x40 <= size <= len(data) - pos and count <= 4096:
                struct_end = pos + 0x34 + count * 32 + 4
                if struct_end <= pos + size and struct_end <= len(data):
                    block_start = (end_addr + 5 - size - 1) & 0xFFFFFFFF
                    block_end = (end_addr + 3) & 0xFFFFFFFF
                    sw = data[pos+26:pos+36].decode("ascii", "replace").strip("\x00 ")
                    entries = []
                    for i in range(count):
                        o = pos + 0x34 + i * 32
                        entries.append({
                            "offset": o, "id": data[o],
                            "start": u32(data, o+4), "end": u32(data, o+8),
                            "initial": u32(data, o+12), "expected": u32(data, o+16),
                            "algo": struct.unpack_from("<H", data, o+28)[0] & 0xFF
                        })
                    blocks.append({
                        "offset": pos, "size": size, "id": ident,
                        "name": BLOCK_NAMES[ident], "block_start": block_start,
                        "block_end": block_end, "sw": sw, "entries": entries
                    })
                    pos += size
                    continue
        pos += 4
    return blocks

def validate_blocks(data, blocks):
    results = []
    for b in blocks:
        for cs in b["entries"]:
            # Translate ECU memory addresses into file offsets.
            start = cs["start"] - b["block_start"] + b["offset"]
            end = cs["end"] - b["block_start"] + b["offset"]
            algo = cs["algo"]
            try:
                if algo == 0x00:
                    value = calc_bosch_crc(data, start, end, cs["initial"])
                    expected = 0x35015001
                    name = "CRC32 (Bosch)"
                elif algo == 0x01:
                    value = calc_add32(data, start, end, cs["initial"])
                    expected = cs["expected"]
                    name = "ADD32"
                elif algo == 0x10:
                    value = calc_add16(data, start, end, cs["initial"])
                    expected = cs["expected"]
                    name = "ADD16"
                else:
                    results.append((b["name"], cs["offset"], f"Unknown 0x{algo:02X}", None, None, "UNKNOWN"))
                    continue
                status = "OK" if value == expected else "MISMATCH"
                results.append((b["name"], cs["offset"], name, value, expected, status))
            except Exception:
                results.append((b["name"], cs["offset"], {0:"CRC32",1:"ADD32",16:"ADD16"}.get(algo, f"0x{algo:02X}"), None, cs["expected"], "OUT OF RANGE"))
    return results

def identify_variant(data, blocks):
    for b in blocks:
        if b["id"] == 0x60:
            off = b["offset"] + 0x78
            raw = data[off:off+100].split(b"\0", 1)[0]
            s = raw.decode("ascii", "ignore")
            for part in s.split("/"):
                if any(x in part for x in ("MED17", "EDC17", "MEDC17")):
                    return part.strip()
    return "Не определён"

def find_cvn_config(data, blocks):
    ds = next((b for b in blocks if b["id"] == 0x60), None)
    if not ds or not blocks: return None
    ds_start, ds_end = ds["block_start"], ds["block_end"]
    base = blocks[0]["block_start"] - blocks[0]["offset"]
    for off in range(0, len(data) - 16, 4):
        ptr, v1, v2, count = (u32(data, off+i) for i in (0,4,8,12))
        if 0x80000000 <= ptr <= 0x807FFFFF and v1 == ds_start and 0x80000000 <= v2 <= 0x807FFFFF and ds_start < v2 <= ds_end and 1 <= count <= 4:
            config_off = ptr - base
            if not (0 <= config_off <= len(data)-4): continue
            mem_ptr = u32(data, config_off)
            mem_off = mem_ptr - base
            if not (0 <= mem_off <= len(data)-32): continue
            regions = []
            for i in range(4):
                a, z = u32(data, mem_off+i*8), u32(data, mem_off+i*8+4)
                if 0x80000000 <= a <= 0x807FFFFF and 0x80000000 <= z <= 0x807FFFFF and z > a:
                    regions.append((a,z))
                else: break
            regions.append((v1,v2))
            return {"base":base, "regions":regions, "config_offset":off}
    return None

def calc_cvn(data, cfg):
    if not cfg: return None
    crc, base = 0xFFFFFFFF, cfg["base"]
    for a,z in cfg["regions"]:
        fs, fe = a-base, z-base
        if fs < 0 or fe > len(data) or fs > fe: return None
        pos = fs
        while pos + 3 <= fe:
            for j in range(4):
                crc = CRC_TABLE[(crc ^ data[pos+j]) & 0xFF] ^ (crc >> 8)
            pos += 4
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("MEDC17 CVN & Checksum Calculator")
        self.geometry("1080x700")
        self.minsize(850, 560)
        self.data = None
        self.path = None
        self.blocks = []
        self.results = []
        self.diff_results = []
        self._ui()

    def _ui(self):
        top = ttk.Frame(self, padding=12); top.pack(fill="x")
        ttk.Label(top, text="MEDC17 CVN & Checksum Calculator", font=("Segoe UI", 17, "bold")).pack(anchor="w")
        ttk.Label(top, text="Read-only Bosch MED17 / EDC17 binary analysis", foreground="#555").pack(anchor="w", pady=(2,10))
        bar = ttk.Frame(top); bar.pack(fill="x")
        ttk.Button(bar, text="Открыть BIN", command=self.open_file).pack(side="left")
        ttk.Button(bar, text="Анализировать", command=self.analyze).pack(side="left", padx=6)
        ttk.Button(bar, text="Сравнить с BIN…", command=self.compare).pack(side="left")
        ttk.Button(bar, text="Экспорт checksum CSV", command=self.export_csv).pack(side="left", padx=6)
        ttk.Button(bar, text="Экспорт различий CSV", command=self.export_diff_csv).pack(side="left")
        ttk.Button(bar, text="Сохранить копию BIN", command=self.save_copy).pack(side="left", padx=6)
        self.file_label = ttk.Label(bar, text="Файл не выбран"); self.file_label.pack(side="left", padx=12)
        self.summary = ttk.LabelFrame(self, text="Информация о файле", padding=10); self.summary.pack(fill="x", padx=12, pady=4)
        self.info = tk.StringVar(value="Откройте BIN-файл для начала анализа.")
        ttk.Label(self.summary, textvariable=self.info, justify="left").pack(anchor="w")
        frame = ttk.LabelFrame(self, text="Контрольные суммы ECU-блоков", padding=8); frame.pack(fill="both", expand=True, padx=12, pady=8)
        cols = ("block","offset","algorithm","calculated","expected","status")
        self.tree = ttk.Treeview(frame, columns=cols, show="headings")
        widths = (180,100,150,130,130,120)
        headings = ("Блок","Offset структуры","Алгоритм","Рассчитано","Ожидается","Статус")
        for c,w,h in zip(cols,widths,headings):
            self.tree.heading(c,text=h); self.tree.column(c,width=w,anchor="center")
        y = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=y.set)
        self.tree.pack(side="left",fill="both",expand=True); y.pack(side="right",fill="y")
        bottom = ttk.LabelFrame(self, text="Журнал / CVN", padding=8); bottom.pack(fill="x", padx=12, pady=(0,12))
        self.log = tk.Text(bottom, height=7, wrap="word", font=("Consolas",9))
        self.log.pack(fill="x")
        self.log.insert("end","ВНИМАНИЕ: CVN-сканер экспериментальный. Если структура не найдена, CVN не рассчитывается. Любой расчёт требует подтверждения на конкретном ECU; подмена CVN не выполняется.\n")

    def say(self, text):
        self.log.insert("end", text + "\n"); self.log.see("end")

    def open_file(self):
        p = filedialog.askopenfilename(title="Выберите BIN-файл", filetypes=[("Binary files","*.bin *.ori *.mod *.eep"),("All files","*.*")])
        if not p: return
        try:
            data = Path(p).read_bytes()
        except Exception as e:
            messagebox.showerror("Ошибка чтения", str(e)); return
        self.path, self.data = Path(p), data
        self.blocks, self.results, self.diff_results = [], [], []
        for item in self.tree.get_children(): self.tree.delete(item)
        self.file_label.config(text=self.path.name)
        self.info.set(f"Файл: {self.path}\nРазмер: {len(data):,} байт (0x{len(data):X})\nSHA-256: {hashlib.sha256(data).hexdigest()}\nCRC32 файла (стандартный): {zlib.crc32(data) & 0xFFFFFFFF:08X}")
        self.say(f"Загружен {self.path.name} — {len(data):,} байт.")

    def analyze(self):
        if self.data is None:
            messagebox.showinfo("Нет файла","Сначала откройте BIN-файл."); return
        for item in self.tree.get_children(): self.tree.delete(item)
        self.blocks = find_blocks(self.data)
        self.results = validate_blocks(self.data, self.blocks)
        variant = identify_variant(self.data, self.blocks)
        cfg = find_cvn_config(self.data, self.blocks)
        cvn = calc_cvn(self.data, cfg) if cfg else None
        ok = sum(1 for r in self.results if r[5] == "OK")
        bad = sum(1 for r in self.results if r[5] in ("MISMATCH","OUT OF RANGE"))
        for r in self.results:
            val = f"{r[3]:08X}" if r[3] is not None else "—"
            exp = f"{r[4]:08X}" if r[4] is not None else "—"
            self.tree.insert("", "end", values=(r[0],f"0x{r[1]:X}",r[2],val,exp,r[5]))
        self.say(f"Найдено блоков: {len(self.blocks)}; структур checksum: {len(self.results)}; OK: {ok}; проблем: {bad}.")
        self.say(f"Предполагаемый вариант ECU: {variant}")
        self.say(f"Экспериментальный CVN-кандидат: {cvn:08X} (не подтверждён)" if cvn is not None else "CVN: конфигурация не найдена — значение не рассчитано.")
        if not self.blocks:
            self.say("Структуры Bosch не обнаружены. Проверьте, что файл является поддерживаемым полным BIN, а не частичным чтением/контейнером.")
        self.info.set(self.info.get().split("\nSHA-256:")[0] + f"\nECU: {variant}\nБлоков: {len(self.blocks)} | Checksum: {len(self.results)} | OK: {ok} | Ошибок: {bad}\nCVN: {f'{cvn:08X}' if cvn is not None else 'не определён'}")

    def compare(self):
        if self.data is None:
            messagebox.showinfo("Нет файла", "Сначала откройте основной BIN-файл."); return
        p = filedialog.askopenfilename(title="Выберите второй BIN-файл", filetypes=[("Binary files", "*.bin *.ori *.mod *.eep"), ("All files", "*.*")])
        if not p: return
        try: other = Path(p).read_bytes()
        except Exception as e:
            messagebox.showerror("Ошибка чтения", str(e)); return
        a, b = self.data, other
        common = min(len(a), len(b))
        changed = [i for i in range(common) if a[i] != b[i]]
        self.diff_results = []
        if changed:
            st = prev = changed[0]
            for off in changed[1:]:
                if off != prev + 1:
                    self.diff_results.append((st, prev + 1, prev + 1 - st))
                    st = off
                prev = off
            self.diff_results.append((st, prev + 1, prev + 1 - st))
        sector_size = 0x10000
        sectors = sorted({off // sector_size for off in changed})
        total_diff = len(changed) + abs(len(a) - len(b))
        self.compare_metadata = {
            "file_a": self.path.name if self.path else "",
            "file_b": Path(p).name,
            "size_a": len(a), "size_b": len(b),
            "sha256_a": hashlib.sha256(a).hexdigest(),
            "sha256_b": hashlib.sha256(b).hexdigest(),
            "different_positions": total_diff,
            "common_length_differences": len(changed),
            "different_ranges": len(self.diff_results),
            "affected_64k_sectors": sectors,
        }
        self.say(f"Сравнение с {Path(p).name}: размер A={len(a):,}, B={len(b):,}; различий в общей части: {len(changed):,}; диапазонов: {len(self.diff_results)}; затронуто секторов 64 KiB: {len(sectors)}.")
        self.say(f"SHA-256 B: {self.compare_metadata['sha256_b']}")
        self.say("Внимание: сравнение показывает только различия байтов; оно не определяет назначение изменений и не подтверждает корректность прошивки.")
        messagebox.showinfo("Сравнение BIN", f"Различий в общей части: {len(changed):,}\nНепрерывных диапазонов: {len(self.diff_results)}\nЗатронуто секторов 64 KiB: {len(sectors)}\nРазмеры: {len(a):,} / {len(b):,} байт\n\nПодробности можно экспортировать в CSV.")

    def export_diff_csv(self):
        if not self.diff_results or not hasattr(self, "compare_metadata"):
            messagebox.showinfo("Нет результатов", "Сначала выполните сравнение двух BIN-файлов."); return
        p = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")], initialfile="medc17_diff_report.csv")
        if not p: return
        try:
            with open(p, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f, delimiter=";")
                w.writerow(["Offset start", "Offset end (exclusive)", "Length bytes", "Sector 64KiB"])
                for st, end, size in self.diff_results:
                    first_sector, last_sector = st // 0x10000, (end - 1) // 0x10000
                    w.writerow([f"0x{st:X}", f"0x{end:X}", size, first_sector if first_sector == last_sector else f"{first_sector}-{last_sector}"])
            messagebox.showinfo("Готово", f"Отчёт различий сохранён:\n{p}")
        except Exception as e: messagebox.showerror("Ошибка экспорта", str(e))

    def save_copy(self):
        if self.data is None or self.path is None:
            messagebox.showinfo("Нет файла", "Сначала откройте BIN-файл."); return
        p = filedialog.asksaveasfilename(title="Сохранить точную копию BIN", defaultextension=".bin", initialfile=self.path.stem + "_copy.bin", filetypes=[("BIN", "*.bin"), ("All files", "*.*")])
        if not p: return
        try:
            Path(p).write_bytes(self.data)
            messagebox.showinfo("Копия сохранена", f"Сохранена побайтовая копия без изменений:\n{p}\n\nSHA-256: {hashlib.sha256(self.data).hexdigest()}")
        except Exception as e: messagebox.showerror("Ошибка сохранения", str(e))

    def export_csv(self):
        if not self.results:
            messagebox.showinfo("Нет результатов","Сначала выполните анализ BIN-файла."); return
        p = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV","*.csv")], initialfile="medc17_report.csv")
        if not p: return
        try:
            with open(p,"w",newline="",encoding="utf-8-sig") as f:
                w=csv.writer(f,delimiter=";")
                w.writerow(["Block","Structure offset","Algorithm","Calculated","Expected","Status"])
                for r in self.results:
                    w.writerow([r[0],f"0x{r[1]:X}",r[2],f"{r[3]:08X}" if r[3] is not None else "",f"{r[4]:08X}" if r[4] is not None else "",r[5]])
            messagebox.showinfo("Готово",f"Отчёт сохранён:\n{p}")
        except Exception as e: messagebox.showerror("Ошибка экспорта",str(e))

if __name__ == "__main__":
    App().mainloop()
