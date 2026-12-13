"""Tạo file CSV "dữ liệu ngoài" từ những dòng mà mô hình CHƯA TỪNG thấy.

Chạy trong thư mục đồ án (cùng chỗ với thư mục data/), sau khi bật venv:

    python make_external_test.py

Cách lấy dòng chưa từng thấy (lặp lại đúng cách prepare_data_groups.py lấy mẫu):
  1. Mỗi file CSV, prepare_data_groups.py chỉ đọc 30.000 dòng đầu rồi bốc ngẫu nhiên (seed 42) một phần.
     Script này tái hiện đúng phép bốc đó, nên biết chính xác dòng nào đã vào tập học/thi và loại chúng ra.
  2. Lấy các dòng còn lại trong 30.000 dòng đầu (đọc nhưng không bốc) và các dòng phía sau (chưa đọc).
  3. Loại mọi dòng có đặc trưng trùng với dòng đã dùng, loại dòng trùng nhau, rồi bốc mẫu.
Kết quả: fl_ids_monitor/external_test.csv (39 cột đặc trưng + cột group + cột type).
Nạp file này vào trang "Phát hiện lưu lượng" như một nguồn dữ liệu bên ngoài.
"""
import os, glob, argparse
import numpy as np
import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--out", default=os.path.join("fl_ids_monitor", "external_test.csv"))
ap.add_argument("--per-group", type=int, default=400, help="số dòng mỗi nhóm tấn công")
ap.add_argument("--benign", type=int, default=2000, help="số dòng Benign")
ap.add_argument("--tail-rows", type=int, default=20000, help="đọc thêm tối đa bấy nhiêu dòng sau dòng thứ READ_ROWS của mỗi file")
# các hằng số dưới đây PHẢI trùng với prepare_data_groups.py
ap.add_argument("--read-rows", type=int, default=30000)
ap.add_argument("--attack-per-group", type=int, default=4000)
ap.add_argument("--benign-total", type=int, default=28000)
ap.add_argument("--seed", type=int, default=42)
a = ap.parse_args()

def group_of(name):
    if "benign" in name.lower(): return "Benign"
    if name.startswith("DDoS-"): return "DDoS"
    if name.startswith("DoS-"): return "DoS"
    if name.startswith("Mirai-"): return "Mirai"
    if name.startswith("Recon-") or name == "VulnerabilityScan": return "Recon"
    if name in {"SqlInjection", "CommandInjection", "XSS", "Uploading_Attack", "BrowserHijacking", "Backdoor_Malware"}: return "Web-based"
    if name == "DictionaryBruteForce": return "BruteForce"
    if name in {"MITM-ArpSpoofing", "DNS_Spoofing"}: return "Spoofing"
    raise ValueError(f"Thu muc khong thuoc nhom nao: {name}")

files = sorted(glob.glob("data/**/*.csv", recursive=True))
if not files:
    raise SystemExit("Không thấy file CSV nào trong data/. Hãy chạy script trong thư mục đồ án.")
folders = {}
for f in files:
    folders.setdefault(os.path.basename(os.path.dirname(f)), []).append(f)
types_in_group = {}
for folder in folders:
    types_in_group.setdefault(group_of(folder), []).append(folder)

used_frames, pool = [], {}     # pool[(group, folder)] = danh sách DataFrame ứng viên
for folder, fl in folders.items():
    g = group_of(folder)
    cap = a.benign_total if g == "Benign" else a.attack_per_group // len(types_in_group[g])
    per_file = max(1, cap // len(fl))
    for f in fl:
        d = pd.read_csv(f, nrows=a.read_rows)
        if len(d) > per_file:
            used = d.sample(per_file, random_state=a.seed)      # đúng như prepare_data_groups.py
            rest = d.drop(used.index)
        else:
            used, rest = d, d.iloc[0:0]
        used_frames.append(used)
        cand = [rest]
        try:
            tail = pd.read_csv(f, skiprows=range(1, a.read_rows + 1), nrows=a.tail_rows)
            if len(tail): cand.append(tail)
        except (pd.errors.EmptyDataError, pd.errors.ParserError):
            pass
        pool.setdefault((g, folder), []).extend(cand)

feat_cols = [c for c in used_frames[0].columns]
used_all = pd.concat(used_frames)
used_hash = set(pd.util.hash_pandas_object(used_all[feat_cols], index=False).values.tolist())
print(f"Đã dùng khi huấn luyện/thi (trước khi loại trùng): {len(used_all):,} dòng")

out_parts, rng_seed = [], a.seed + 1
print(f"\n{'Nhóm':12s} {'sẵn có':>9s} {'lấy':>6s}")
for g in ["DDoS", "DoS", "Mirai", "Recon", "Web-based", "BruteForce", "Spoofing", "Benign"]:
    want = a.benign if g == "Benign" else a.per_group
    types = [k for k in pool if k[0] == g]
    avail_total, taken = 0, []
    for i, k in enumerate(types):
        df = pd.concat(pool[k]).reset_index(drop=True)
        df = df.replace([np.inf, -np.inf], np.nan).fillna(0)
        h = pd.util.hash_pandas_object(df[feat_cols], index=False)
        df = df[~h.isin(used_hash)].drop_duplicates(subset=feat_cols)
        avail_total += len(df)
        need = want // len(types) + (1 if i < want % len(types) else 0)
        if len(df):
            part = df.sample(min(need, len(df)), random_state=rng_seed).copy()
            part["group"] = g; part["type"] = k[1]
            taken.append(part)
    got = sum(len(t) for t in taken)
    print(f"{g:12s} {avail_total:9,d} {got:6d}" + ("   <- không có dòng mới nào" if got == 0 else "   <- ít hơn mong muốn" if got < want else ""))
    out_parts.extend(taken)

res = pd.concat(out_parts).sample(frac=1, random_state=rng_seed).reset_index(drop=True)
os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
res.to_csv(a.out, index=False, float_format="%.6g")
print(f"\nĐã ghi {len(res):,} dòng -> {a.out}")
print("Nạp file này vào trang 'Phát hiện lưu lượng' của app. Mô hình chưa từng thấy các dòng này.")