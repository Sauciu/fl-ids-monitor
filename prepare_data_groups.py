import os, glob
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

SEED = 42
NUM_CLIENTS = 10
ATTACK_PER_GROUP = 4000    # số mẫu mỗi nhóm tấn công (chia đều cho các loại trong nhóm)
BENIGN_TOTAL = 28000       # tổng số mẫu Benign
READ_ROWS = 30000          # chỉ đọc tối đa số dòng này mỗi file
np.random.seed(SEED)

# xét tên thư mục xếp thành 7 nhóm tấn công theo bài CICIoT2023 (Neto et al., 2023)
def group_of(name):
    if "benign" in name.lower():
        return "Benign"
    if name.startswith("DDoS-"):
        return "DDoS"
    if name.startswith("DoS-"):
        return "DoS"
    if name.startswith("Mirai-"):
        return "Mirai"
    if name.startswith("Recon-") or name == "VulnerabilityScan":
        return "Recon"
    if name in {"SqlInjection", "CommandInjection", "XSS", "Uploading_Attack",
                "BrowserHijacking", "Backdoor_Malware"}:
        return "Web-based"
    if name == "DictionaryBruteForce":
        return "BruteForce"
    if name in {"MITM-ArpSpoofing", "DNS_Spoofing"}:
        return "Spoofing"
    raise ValueError(f"Thu muc khong thuoc nhom nao: {name}")

# tìm mọi file CSV, xếp theo chữ cái
files = sorted(glob.glob("data/**/*.csv", recursive=True))
#gom các file CSV theo thư mục (mỗi thư mục là một loại tấn công)
folders = {}
for f in files:
    folders.setdefault(os.path.basename(os.path.dirname(f)), []).append(f)

# gom tên các loại theo nhóm, để biết mỗi nhóm có mấy loại
types_in_group = {}
for folder in folders:
    types_in_group.setdefault(group_of(folder), []).append(folder)

parts = []#list rỗng để lấy mỗi loại tấn công 1 bảng thông tin

# với mỗi thư mục (loại): tính số dòng cần lấy, bốc ngẫu nhiên từ các file của nó, gắn nhãn label/type/group rồi cất vào parts
for folder, fl in folders.items():
    g = group_of(folder)
    cap = BENIGN_TOTAL if g == "Benign" else ATTACK_PER_GROUP // len(types_in_group[g])
    per_file = max(1, cap // len(fl))
    chunks = []
    for f in fl:
        d = pd.read_csv(f, nrows=READ_ROWS)
        if len(d) > per_file:
            d = d.sample(per_file, random_state=SEED)
        chunks.append(d)
    part = pd.concat(chunks)
    part["label"] = 0 if g == "Benign" else 1
    part["type"] = folder
    part["group"] = g
    parts.append(part)
    print(f"{folder:30s} {g:11s} lấy {len(part):6d} dòng")

df = pd.concat(parts, ignore_index=True)# gộp các bảng ở parts lại thành 1 bảng

#danh sách tên các cột đặc trưng (39 cột mô tả lưu lượng mạng)
feat_cols = [c for c in df.columns if c not in ("label", "type", "group")]

#xóa các dòng có thông tin trùng nhau rồi đánh số thứ tự lại cho liền mạch.
#Dòng giống nhau có thể rơi vào cả train lẫn test, máy gặp lại đúng câu đã học nên điểm thi cao hơn thực lực.
df = df.drop_duplicates(subset=feat_cols).reset_index(drop=True)

y = df["label"].values.astype(np.int64)# đặt y là đáp án đổi sang numpy
grp = df["group"].values.astype(str)# nhóm là grp
X = df[feat_cols].replace([np.inf, -np.inf], np.nan).fillna(0).values.astype(np.float32)

print("\nSố mẫu sau khi loại trùng:")
for g in ["DDoS", "DoS", "Mirai", "Recon", "Web-based", "BruteForce", "Spoofing", "Benign"]:
    print(f"  {g:11s} {(grp == g).sum():6d}")

# 1) Tập kiểm tra sạch: 20%, phân tầng theo nhóm
idx_all = np.arange(len(y))# đánh STT cho mẫu
idx_rest, idx_te = train_test_split(idx_all, test_size=0.2, stratify=grp, random_state=SEED)
# chia 20% mẫu (đều theo nhóm) để thi (mỗi nhóm lấy 20%), 80% còn lại chia tiếp ở bước sau

# 2) Tập Benign riêng để chọn ngưỡng: 25% của Benign còn lại (25%/80%)
rest_benign = idx_rest[y[idx_rest] == 0]#lấy STT của các mẫu có nhãn 0
rest_attack = idx_rest[y[idx_rest] == 1]#lấy STT của các mẫu có nhãn 1

#lấy 25% số Benign còn lại (sau khi đã tách tập thi) để chọn ngưỡng
idx_tr_benign, idx_cal = train_test_split(rest_benign, test_size=0.25, random_state=SEED)
idx_tr = np.concatenate([idx_tr_benign, rest_attack])#gộp phần còn lại của Benign và tấn công

# 3) Chuẩn hóa: chỉ fit trên train
#đưa 39 cột đặc trưng về cùng một thang đo, rồi tách ra 3 tập (học, thi, hiệu chỉnh) (đưa vè cùng đơn vị)
scaler = StandardScaler().fit(X[idx_tr])
def tf(ix):
    return scaler.transform(X[ix]).astype(np.float32)
X_tr, y_tr = tf(idx_tr), y[idx_tr]
X_te, y_te, g_te = tf(idx_te), y[idx_te], grp[idx_te]
X_cal = tf(idx_cal)

# 4) Chia train đều (IID) cho 10 client
perm = np.random.permutation(len(y_tr))
client_idx = np.array_split(perm, NUM_CLIENTS)
clients = {}
for i, ix in enumerate(client_idx):
    clients[f"X_{i}"] = X_tr[ix]
    clients[f"y_{i}"] = y_tr[ix]

np.savez_compressed("processed_groups.npz", X_train=X_tr, y_train=y_tr,
                    X_test=X_te, y_test=y_te, g_test=g_te, X_cal=X_cal, **clients)

print("\nTrain:", X_tr.shape, "| Test:", X_te.shape, "| Benign hiệu chỉnh:", X_cal.shape)
#X_tr.shape	(số mẫu train, số cột)
#X_te.shape	(số mẫu thi, số cột)
#X_cal.shape	(số mẫu chọn ngưỡng, số cột)

print("Số mẫu kiểm tra mỗi nhóm:")
for g in ["DDoS", "DoS", "Mirai", "Recon", "Web-based", "BruteForce", "Spoofing", "Benign"]:
    print(f"  {g:11s} {(g_te == g).sum():6d}")# đếm và in số mẫu thi của nhóm đó
for i, ix in enumerate(client_idx):
    print(f"Client {i}: {len(ix)} mẫu, Attack {y_tr[ix].mean():.1%}")
    #in mỗi client có bao nhiêu mẫu và bao nhiêu phần trăm là mẫu tấn công.