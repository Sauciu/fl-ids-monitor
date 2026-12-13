import pandas as pd

df = pd.read_csv("results_groups.csv")
df = df[df.group != "Benign(FPR thuc)"]
GROUPS = ["DDoS", "DoS", "Mirai", "Recon", "Web-based", "BruteForce", "Spoofing"]

def cell(r):
    return f"{100*r['mean']:.1f} ± {100*r['std']:.1f}"

for fpr in sorted(df.fpr_target.unique()):
    for mf in (0.1, 0.2, 0.3):
        out = []
        for g in GROUPS:
            def get(agg, m):
                x = df[(df.fpr_target == fpr) & (df.group == g) &
                       (df.aggregator == agg) & (df.malicious == m)]
                return x.iloc[0]
            clean = get("FedAvg", 0.0)
            fa = get("FedAvg", mf)
            tm = get("TrimmedMean", mf)
            out.append({"Nhom": g,
                        "FedAvg, khong tan cong": cell(clean),
                        f"FedAvg, {int(mf*100)}% doc hai": cell(fa),
                        f"TrimmedMean, {int(mf*100)}% doc hai": cell(tm),
                        "Chenh lech (TM - FedAvg)": f"{100*(tm['mean']-fa['mean']):+.1f}"})
        t = pd.DataFrame(out)
        name = f"table_fpr{int(fpr*100)}_mal{int(mf*100)}.csv"
        t.to_csv(name, index=False, encoding="utf-8-sig")
        print(f"\n== FPR {fpr:.0%}, {int(mf*100)}% client doc hai ({name}) ==")
        print(t.to_string(index=False))