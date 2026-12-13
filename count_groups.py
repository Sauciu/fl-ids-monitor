import os, glob
from collections import defaultdict
import pandas as pd

READ_ROWS = 30000   # prepare_data_groups.py mỗi file CSV chỉ đọc tối đa 30.000 dòng đầu tiên

#phân loại (thư mục) thành 7 nhóm tấn công theo bài CICIoT2023 (Neto et al., 2023)
GROUPS = {
    "DDoS": lambda n: n.startswith("DDoS-"),
    "DoS": lambda n: n.startswith("DoS-"),
    "Mirai": lambda n: n.startswith("Mirai-"),
    "Recon": lambda n: n.startswith("Recon-") or n == "VulnerabilityScan",
    "Web-based": lambda n: n in {"SqlInjection", "CommandInjection", "XSS",
                                 "Uploading_Attack", "BrowserHijacking",
                                 "Backdoor_Malware"},
    "BruteForce": lambda n: n == "DictionaryBruteForce",
    "Spoofing": lambda n: n in {"MITM-ArpSpoofing", "DNS_Spoofing"},
    "Benign": lambda n: "benign" in n.lower(),
}

def group_of(name):
    for g, f in GROUPS.items():
        if f(name):
            return g
    return "KHAC"

files = sorted(glob.glob("data/**/*.csv", recursive=True))
if not files:
    raise SystemExit("Khong tim thay file CSV nao trong thu muc data/")

# ---------- 1. Cấu trúc dữ liệu ----------
folders = defaultdict(lambda: [0, 0])          # mỗi thư mục [số file, dung lượng], ban đầu là [0, 0]

#đếm file và cộng dung lượng
for f in files:
    folder = os.path.basename(os.path.dirname(f))
    folders[folder][0] += 1
    folders[folder][1] += os.path.getsize(f)

sample = pd.read_csv(files[0], nrows=5000)
print("=== CAU TRUC DU LIEU ===")
print("So file CSV:", len(files))
print("So thu muc (loai luu luong):", len(folders))
print("So cot dac trung:", sample.shape[1])
print("Ten cac cot:", list(sample.columns))
print("Cot khong phai so:", sample.select_dtypes(exclude="number").columns.tolist())
print("Cot nhan: khong co cot nhan rieng; nhan = ten thu muc chua file")

print(f"\n{'Thu muc':35s} {'so file':>8s} {'MB':>10s}")
for k, (n, size) in sorted(folders.items()):
    print(f"{k:35s} {n:8d} {size/1e6:10.1f}")

# ---------- 2. Số dòng theo loại và theo nhóm ----------
def count_rows(path):
    """Số dòng dữ liệu của file, tối đa READ_ROWS (không đếm dòng tiêu đề)."""
    n = 0
    with open(path, "rb") as fh:
        for _ in fh:
            n += 1
            if n > READ_ROWS:          # dòng tiêu đề + READ_ROWS dòng dữ liệu
                break
    return min(max(n - 1, 0), READ_ROWS)

#cộng số dòng của từng loại (thư mục).
per_type = defaultdict(int)
for f in files:
    per_type[os.path.basename(os.path.dirname(f))] += count_rows(f)

#in tổng file theo loại
print("\n=== SO DONG THEO LOAI VA NHOM ===")
print(f"{'Loai (thu muc)':30s} {'nhom':14s} {'dong co the doc':>16s}")
per_group = defaultdict(lambda: [0, 0])
for t, n in sorted(per_type.items()):
    g = group_of(t)
    per_group[g][0] += 1
    per_group[g][1] += n
    print(f"{t:30s} {g:14s} {n:16d}")

#in tổng file theo nhóm
print("\nTong theo nhom")
for g, (k, n) in per_group.items():
    print(f"{g:14s} {k:3d} loai  {n:9d} dong")
if "KHAC" in per_group:
    print("\nCANH BAO: co thu muc khong thuoc nhom nao (nhom KHAC), can kiem tra lai.")