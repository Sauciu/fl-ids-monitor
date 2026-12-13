"""Lõi mô phỏng IDS học liên kết: dữ liệu, mô hình, tấn công, gộp tham số, chọn ngưỡng.
File này chỉ định nghĩa hàm, không tự chạy thí nghiệm.
Dùng chung cho attack_defense_groups.py (chạy 24 lượt) và demo.ipynb."""
import os
import numpy as np
import torch, torch.nn as nn

NUM_CLIENTS = 10
ROUNDS = 30
LOCAL_EPOCHS = 1
BS = 128
LR = 1e-3
FLIP_RATIO = 1.0              # đổi nhãn 100% mẫu Attack của client độc hại
SEEDS = [42, 123, 2026]
MAL_FRACS = [0.0, 0.1, 0.2, 0.3]# tỉ lệ client độc hại: 0%, 10%, 20%, 30%
FPR_TARGETS = [0.01, 0.05]    # mức cảnh báo nhầm cố định
GROUPS = ["DDoS", "DoS", "Mirai", "Recon", "Web-based", "BruteForce", "Spoofing"]
DATA_FILE = "processed_groups.npz"
MODEL_DIR = "models"

d = np.load(DATA_FILE, allow_pickle=True)
X_te, y_te, g_te = d["X_test"], d["y_test"], d["g_test"]# lấy dữ liệu thi, đáp án, tên nhóm
X_te_t = torch.tensor(X_te)# đổi dữ liệu thi sang tensor để mô hình đọc được và tính toán
X_cal_t = torch.tensor(d["X_cal"])# đổi dữ liệu Benign (dùng để tính ngưỡng sau này) sang tensor
base = [(torch.tensor(d[f"X_{i}"]), torch.tensor(d[f"y_{i}"])) for i in range(NUM_CLIENTS)]
#lấy dữ liệu học của 10 client, đổi sang tensor, cất vào list base


def make_model():# tạo một mô hình AI mới
    return nn.Sequential(nn.Linear(39, 64), nn.ReLU(),
                         nn.Linear(64, 32), nn.ReLU(), nn.Linear(32, 1))


def get_vec(m):# lấy toàn bộ w, b của mô hình m, xếp thành một hàng dài
    return torch.cat([p.data.view(-1) for p in m.parameters()])


def set_vec(m, vec):# xếp dãy số thành các bảng w, b trong mô hình
    i = 0
    for p in m.parameters():
        n = p.numel()
        p.data.copy_(vec[i:i + n].view_as(p))
        i += n


def flip_labels(y, ratio):#phần tấn công: đổi nhãn tấn công (1) thành an toàn (0).
    """Label Flipping: đổi nhãn Attack (1) thành Benign (0)."""
    y = y.clone()
    idx = (y == 1).nonzero().squeeze(1)
    n = int(ratio * len(idx))
    idx = idx[torch.randperm(len(idx))[:n]]
    y[idx] = 0                       # Attack -> Benign
    return y


def local_train(gvec, X, y):# một client nhận w, b của server, học trên dữ liệu riêng, trả w, b mới
    """Một client học trên dữ liệu riêng. Trả (vector tham số mới, loss trung bình)."""
    m = make_model()
    set_vec(m, gvec)
    opt = torch.optim.Adam(m.parameters(), lr=LR)
    lf = nn.BCEWithLogitsLoss()
    m.train()
    tot, cnt = 0.0, 0
    for _ in range(LOCAL_EPOCHS):
        perm = torch.randperm(len(y))
        for i in range(0, len(perm), BS):
            b = perm[i:i + BS]
            opt.zero_grad()
            loss = lf(m(X[b]).squeeze(1), y[b].float())
            loss.backward()
            opt.step()
            tot += loss.item() * len(b)
            cnt += len(b)
    return get_vec(m), tot / max(cnt, 1)


def fedavg(ups, sizes):# server lấy trung bình w, b của cả 10 client
    """FedAvg: trung bình có trọng số theo số mẫu huấn luyện của từng client."""
    w = torch.tensor(sizes, dtype=torch.float32)
    w = w / w.sum()
    return (torch.stack(ups) * w.view(-1, 1)).sum(0)


def trimmed_mean(ups, trim_ratio):
    #lấy w1 của cả 10 client → sắp xếp → bỏ lớn nhất, nhỏ nhất → trung bình → w1 chung mới
    s = torch.stack(ups)
    k = int(round(trim_ratio * s.shape[0]))
    s, _ = torch.sort(s, dim=0)
    return s[k:s.shape[0] - k].mean(0)


def scores(vec, X):
    # cho mô hình chấm điểm nghi ngờ tấn công cho từng mẫu, càng cao càng giống tấn công; Điểm = tấn công − an toàn
    """Điểm 'là tấn công' = logit đầu ra duy nhất (sigmoid(logit) = xác suất Attack). Càng cao càng giống tấn công."""
    m = make_model()
    set_vec(m, vec)
    m.eval()
    with torch.no_grad():
        out = m(X)
    return out[:, 0].numpy()


def thresholds_from_calibration(vec):
    """Ngưỡng cho từng FPR mục tiêu, chọn trên tập Benign riêng."""
    s_cal = scores(vec, X_cal_t)
    return {fpr: float(np.quantile(s_cal, 1.0 - fpr)) for fpr in FPR_TARGETS}   # chỉ fpr phần Benign vượt ngưỡng


def evaluate(vec, thr):
    """Với mỗi FPR: số mẫu và số mẫu bị cảnh báo của từng nhóm (gồm Benign) trên test sạch."""
    s_te = scores(vec, X_te_t)
    res = {}
    for fpr in FPR_TARGETS:
        pred = s_te > thr[fpr]
        res[fpr] = {g: (int((g_te == g).sum()), int(pred[g_te == g].sum()))
                    for g in GROUPS + ["Benign"]}
    return res


def recall_by_group(vec, thr=None):#tìm ngưỡng từ mẫu an toàn (thấp hơn ngưỡng là an toàn cao hơn là tấn công)
    """Với mỗi mức FPR: dùng ngưỡng chọn trên Benign riêng, tính Recall từng nhóm."""
    if thr is None:
        thr = thresholds_from_calibration(vec)
    ev = evaluate(vec, thr)
    result = {}
    for fpr in FPR_TARGETS:
        row = {g: ev[fpr][g][1] / ev[fpr][g][0] for g in GROUPS}
        row["Benign(FPR thuc)"] = ev[fpr]["Benign"][1] / ev[fpr]["Benign"][0]   # kiểm tra: phải gần fpr
        result[fpr] = row
    return result


def model_path(agg, mal_frac, seed):
    return os.path.join(MODEL_DIR, f"{agg}_mal{int(round(mal_frac * 100))}_seed{seed}.pt")


def save_model(path, gvec, thr, agg, trim, mal_frac, seed):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    torch.save({"gvec": gvec, "thr": thr, "aggregator": agg, "trim": trim,
                "malicious": mal_frac, "seed": seed}, path)


def load_model(path):
    """Trả (mô hình đã nạp trọng số, dict ngưỡng {0.01: .., 0.05: ..}, thông tin cấu hình)."""
    ck = torch.load(path, map_location="cpu", weights_only=False)
    m = make_model()
    set_vec(m, ck["gvec"])
    m.eval()
    return m, ck["thr"], ck


def run(agg, trim, mal_frac, seed, rounds=ROUNDS, save=True, verbose=False):
    #gắn bao nhiêu client độc hại cho học 30 vòng rồi chấm (mỗi cấu hình học 30 vòng với 3 seed)
    """Học liên kết `rounds` vòng. Trả (recall theo nhóm, vector toàn cục, ngưỡng, loss từng vòng, số đếm từng nhóm)."""
    torch.manual_seed(seed)
    np.random.seed(seed)
    n_mal = int(round(mal_frac * NUM_CLIENTS))
    mal_ids = set(np.random.permutation(NUM_CLIENTS)[:n_mal].tolist())
    clients = []
    for i, (X, y) in enumerate(base):
        clients.append((X, flip_labels(y, FLIP_RATIO) if i in mal_ids else y))
    sizes = [len(y) for _, y in clients]
    gvec = get_vec(make_model())
    losses = []
    for r in range(rounds):
        outs = [local_train(gvec, X, y) for X, y in clients]
        ups = [o[0] for o in outs]
        losses.append(float(np.mean([o[1] for o in outs])))
        gvec = fedavg(ups, sizes) if agg == "FedAvg" else trimmed_mean(ups, trim)
        if verbose:
            print(f"Vong {r + 1}/{rounds}  loss trung binh = {losses[-1]:.4f}")
    thr = thresholds_from_calibration(gvec)
    if save:
        save_model(model_path(agg, mal_frac, seed), gvec, thr, agg, trim, mal_frac, seed)
    return recall_by_group(gvec, thr), gvec, thr, losses, evaluate(gvec, thr)