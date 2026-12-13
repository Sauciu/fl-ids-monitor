"""Chạy 8 cấu hình x 3 seed = 24 lượt. Lưu:
 - results_groups.csv : Recall theo nhóm, trung bình ± độ lệch chuẩn của 3 seed
 - results_detail.csv : từng lượt (seed, ngưỡng, FPR test, số mẫu, số phát hiện, số bỏ sót, Recall)
 - loss_by_round.csv  : loss từng vòng
 - models/*.pt        : trọng số mô hình toàn cục + 2 ngưỡng"""
import numpy as np, pandas as pd
from fl_core import (SEEDS, MAL_FRACS, FPR_TARGETS, GROUPS, run)

# 8 cấu hình: FedAvg và Trimmed Mean (tỉ lệ cắt = tỉ lệ client độc hại, tối thiểu 0,1)
configs = []
for mf in MAL_FRACS:
    configs.append(("FedAvg", 0.0, mf))
    configs.append(("TrimmedMean", max(mf, 0.1), mf))

rows, loss_rows, detail_rows = [], [], []
for agg, trim, mf in configs:
    outs = [run(agg, trim, mf, s) for s in SEEDS]
    runs = [o[0] for o in outs]
    for s, o in zip(SEEDS, outs):
        _, _, thr, losses, ev = o
        for r, l in enumerate(losses, 1):
            loss_rows.append(dict(aggregator=agg, malicious=mf, seed=s, round=r, loss=l))
        for fpr in FPR_TARGETS:
            n_b, det_b = ev[fpr]["Benign"]
            for g in GROUPS:
                n, det = ev[fpr][g]
                detail_rows.append(dict(seed=s, aggregator=agg, trim=trim, malicious=mf,
                                        fpr_target=fpr, threshold=thr[fpr], fpr_test=det_b / n_b,
                                        group=g, n=n, detected=det, missed=n - det, recall=det / n))
    for fpr in FPR_TARGETS:
        for g in GROUPS + ["Benign(FPR thuc)"]:
            vals = np.array([r[fpr][g] for r in runs])
            rows.append(dict(aggregator=agg, trim=trim, malicious=mf, fpr_target=fpr,
                             group=g, mean=vals.mean(), std=vals.std()))
    line = " ".join(f"{g[:5]}={np.mean([r[0.01][g] for r in runs]):.2f}" for g in GROUPS)
    print(f"{agg:11s} trim={trim:.1f} mal={mf:.0%} | FPR1%: {line}", flush=True)
    pd.DataFrame(rows).to_csv("results_groups.csv", index=False)   # lưu dần
    pd.DataFrame(detail_rows).to_csv("results_detail.csv", index=False)
    pd.DataFrame(loss_rows).to_csv("loss_by_round.csv", index=False)

print("\nDa luu results_groups.csv, results_detail.csv, loss_by_round.csv va thu muc models/ (24 file .pt)")