"""Xuất mô hình, bộ chuẩn hóa và kết quả thực nghiệm sang định dạng web.

Chạy MỘT LẦN trong thư mục đồ án (cùng chỗ với fl_core.py, models/, results_groups.csv ...):

    python export_for_web.py

Kết quả (mặc định thư mục fl_ids_monitor/):
    data.js            24 mô hình + ngưỡng + bộ chuẩn hóa + kết quả + loss + vài trăm dòng CSV mẫu
    sample_traffic.csv ~2.000 dòng lưu lượng mẫu lấy từ tập thi (mô hình chưa từng học các dòng này)

Sau đó mở fl_ids_monitor/index.html bằng trình duyệt (index.html, app.js, core.js nằm sẵn trong thư mục đó).
Script không huấn luyện lại gì cả, chỉ đọc những gì đã có.
"""
import os, sys, json, base64, argparse
import numpy as np
import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--out", default="fl_ids_monitor", help="thư mục xuất ra (nơi chứa index.html)")
ap.add_argument("--csv-rows-per-group", type=int, default=200, help="số dòng mỗi nhóm tấn công trong sample_traffic.csv")
args = ap.parse_args()

import torch
from fl_core import SEEDS, MAL_FRACS, GROUPS, FPR_TARGETS, model_path

# 1) Giữ lại tập thi cũ để so sánh với lần tiền xử lý lại (đảm bảo cùng cách chia dữ liệu)
old_test = None
if os.path.exists("processed_groups.npz"):
    old = np.load("processed_groups.npz", allow_pickle=True)
    old_test, g_test = old["X_test"].copy(), old["g_test"].copy()

# 2) Tiền xử lý lại để lấy bộ chuẩn hóa (scaler) vì lúc huấn luyện chưa lưu nó.
#    prepare_data_groups.py có seed cố định nên cho đúng kết quả cũ; nó sẽ ghi lại processed_groups.npz y hệt.
print("Đang chạy lại prepare_data_groups.py để lấy bộ chuẩn hóa (mất khoảng như lần đầu)...")
import prepare_data_groups as P
FEATS = list(P.feat_cols)
if len(FEATS) != 39:
    sys.exit(f"Số đặc trưng là {len(FEATS)}, không phải 39.")
if old_test is not None:
    same = old_test.shape == P.X_te.shape and np.allclose(old_test, P.X_te, atol=1e-4)
    print("Tập thi sau khi tiền xử lý lại:", "TRÙNG với lần trước" if same else
          "KHÁC lần trước - các mô hình có thể đã huấn luyện trên cách chia khác, hãy kiểm tra lại!")
    g_test = P.g_te if not same else g_test
else:
    g_test = P.g_te
scaler = {"mean": [float(x) for x in P.scaler.mean_], "std": [float(x) for x in P.scaler.scale_]}

# 3) Mô hình
def vec_b64(v):
    v = v.detach().cpu().numpy() if hasattr(v, "detach") else np.asarray(v)
    return base64.b64encode(v.astype("<f4").tobytes()).decode()

models, miss = {}, []
for agg in ("FedAvg", "TrimmedMean"):
    for mf in MAL_FRACS:
        for s in SEEDS:
            p = model_path(agg, mf, s)
            if not os.path.exists(p):
                miss.append(p); continue
            ck = torch.load(p, map_location="cpu", weights_only=False)
            models[f"{agg}|{int(round(mf * 100))}|{s}"] = {
                "w": vec_b64(ck["gvec"]),
                "thr": {f"{k}": float(v) for k, v in ck["thr"].items()}}
if miss:
    print("CẢNH BÁO: thiếu", len(miss), "file mô hình, ví dụ:", miss[0])

# 4) Kết quả và loss
res = {}
df = pd.read_csv("results_groups.csv")
for _, r in df.iterrows():
    key = f"{r.aggregator}|{int(round(r.malicious * 100))}"
    g = "Benign" if r.group.startswith("Benign") else r.group
    res.setdefault(key, {}).setdefault(f"{r.fpr_target}", {})[g] = [float(r["mean"]), float(r["std"])]
loss = {}
ld = pd.read_csv("loss_by_round.csv")
for (a, m), g in ld.groupby(["aggregator", "malicious"]):
    piv = g.pivot(index="round", columns="seed", values="loss")
    loss[f"{a}|{int(round(m * 100))}"] = {"mean": [round(float(x), 5) for x in piv.mean(axis=1)],
                                          "std": [round(float(x), 5) for x in piv.std(axis=1, ddof=0)]}
counts = {g: int((g_test == g).sum()) for g in GROUPS + ["Benign"]}

# 5) CSV mẫu từ tập thi (đặc trưng GỐC, chưa chuẩn hóa) + cột group
rng = np.random.default_rng(0)
te = np.asarray(P.idx_te)
def pick(per_group, per_benign):
    ids = []
    for g in GROUPS + ["Benign"]:
        pool = te[P.grp[te] == g]
        k = per_benign if g == "Benign" else per_group
        ids.extend(rng.choice(pool, min(k, len(pool)), replace=False))
    ids = np.array(ids); rng.shuffle(ids); return ids
def frame(ids):
    d = pd.DataFrame(P.X[ids], columns=FEATS); d["group"] = P.grp[ids]; return d
os.makedirs(args.out, exist_ok=True)
big = frame(pick(args.csv_rows_per_group, 3 * args.csv_rows_per_group))
big.to_csv(os.path.join(args.out, "sample_traffic.csv"), index=False, float_format="%.6g")
small = frame(pick(45, 80))
sample_txt = small.to_csv(index=False, float_format="%.6g")

data = {"meta": {"source": "export", "groups": GROUPS, "counts": counts, "train": int(P.X_tr.shape[0]),
                 "test": int(P.X_te.shape[0]), "cal": int(P.X_cal.shape[0]), "seeds": SEEDS, "rounds": 30, "clients": 10},
        "results": res, "loss": loss, "models": models, "scaler": scaler, "sample": sample_txt}
with open(os.path.join(args.out, "data.js"), "w", encoding="utf-8") as f:
    f.write("window.FLIDS_DATA=" + json.dumps(data, ensure_ascii=False, separators=(",", ":")) + ";\n")
print(f"\nXong: {len(models)} mô hình, {len(res)} cấu hình kết quả -> {args.out}/data.js, {args.out}/sample_traffic.csv")
print("Bước tiếp theo: mở", os.path.join(args.out, "index.html"), "bằng trình duyệt (cần có sẵn index.html, app.js, core.js trong thư mục đó).")
