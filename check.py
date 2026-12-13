import pandas as pd
df = pd.read_csv("results_groups.csv")
x = df[df.group == "Benign(FPR thuc)"]
print(x[["aggregator", "malicious", "fpr_target", "mean"]].round(4).to_string(index=False))
t = df[(df.aggregator == "TrimmedMean") & (df.malicious == 0.0) & (df.group != "Benign(FPR thuc)")]
print(t[["fpr_target", "group", "mean", "std"]].round(3).to_string(index=False))