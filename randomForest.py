from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
import pandas as pd
from sklearn.metrics import confusion_matrix
import numpy as np
import matplotlib.pyplot as plt
from sklearn.model_selection import GroupShuffleSplit
import joblib

file_path = "data/clean.parquet"
df = pd.read_parquet(file_path)
# print(df.shape)
# print(df.head())
# print(df.columns.tolist())


ddos = df[df["source_file"] ==
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"]

portscan = df[df["source_file"] ==
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"]

combined = pd.concat([ddos, portscan], ignore_index=True)

# print(ddos.shape)
# print(portscan.shape)

# print(ddos["attack"].value_counts())
# print(portscan["attack"].value_counts())


features = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s"
]


# --------------------------------------------------------------

#training model on only ddos
X = ddos[features]
y = ddos["Label"]
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
new_model = RandomForestClassifier(random_state=42, n_jobs=-1)
new_model.fit(X_train, y_train)

# --------------------------------------------------------------
#training model on both ddos and portscan
X2 = portscan[features]
y2 = portscan["Label"]
X_scan_train, X_scan_test, y_scan_train, y_scan_test = train_test_split(X2, y2, test_size=0.2, random_state=42, stratify=portscan["Label"])
#stratify - When selecting rows, approximately preserve the original proportion of each class in both portions.
X_mixed_train = pd.concat([X_train, X_scan_train])
y_mixed_train = pd.concat([y_train, y_scan_train])

mixed_model = RandomForestClassifier(random_state=42, n_jobs=-1)
mixed_model.fit(X_mixed_train, y_mixed_train)


# --------------------------------------------------------------

X_all = combined[features]
y_all = combined["Label"]

groups = pd.util.hash_pandas_object(X_all, index=False)

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.2,
    random_state=42
)

train_idx, test_idx = next(
    splitter.split(X_all, y_all, groups=groups)
)

X_group_train = X_all.iloc[train_idx]
X_group_test = X_all.iloc[test_idx]

y_group_train = y_all.iloc[train_idx]
y_group_test = y_all.iloc[test_idx]

group_model = RandomForestClassifier(random_state=42, n_jobs=-1)
group_model.fit(X_group_train, y_group_train)

# --------------------------------------------------------------
# both models predicting ddos eval rows
ddos_pred = new_model.predict(X_test) 
mixed_ddos_pred = mixed_model.predict(X_test)

# --------------------------------------------------------------
scan_pred = new_model.predict(X_scan_test)
mixed_scan_pred = mixed_model.predict(X_scan_test)

# --------------------------------------------------------------

group_pred = group_model.predict(X_group_test)
test_rows = combined.iloc[test_idx]

test_rows[features + ["Label", "attack"]].to_parquet(
    "data/heldout_flows.parquet",
    index=False
)

print(test_rows["attack"].value_counts())

print(confusion_matrix(y_group_test, group_pred, labels=[0, 1]))

results = test_rows[["attack"]].copy()
results["prediction"] = group_pred

print(pd.crosstab(results["attack"], results["prediction"]))


print("\nDDoS evaluation — original model:")
print(confusion_matrix(y_test, ddos_pred, labels=[0, 1]))

print("\nDDoS evaluation — mixed model:")
print(confusion_matrix(y_test, mixed_ddos_pred, labels=[0, 1]))

print("\nPortScan evaluation — original model:")
print(confusion_matrix(y_scan_test, scan_pred, labels=[0, 1]))

print("\nPortScan evaluation — mixed model:")
print(confusion_matrix(y_scan_test, mixed_scan_pred, labels=[0, 1]))

joblib.dump(group_model, "models/vigil_rf.joblib")

