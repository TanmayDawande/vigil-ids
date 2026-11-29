from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
import pandas as pd
from sklearn.metrics import confusion_matrix
import numpy as np
import matplotlib.pyplot as plt

file_path = "data/clean.parquet"
df = pd.read_parquet(file_path)
# print(df.shape)
# print(df.head())
# print(df.columns.tolist())


ddos = df[df["source_file"] ==
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"]

portscan = df[df["source_file"] ==
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"]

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

training_patterns = X_mixed_train.drop_duplicates()

scan_check = X_scan_test.merge(
    training_patterns,
    on=features,
    how="left",
    indicator=True,
    validate="many_to_one"
)

seen_before = scan_check["_merge"] == "both"

print("PortScan evaluation rows:", len(scan_check))
print("Rows matching training:", seen_before.sum())
print("Overlap percentage:", round(seen_before.mean() * 100, 2))


ddos_check = X_test.merge(
    training_patterns,
    on=features,
    how="left",
    indicator=True,
    validate="many_to_one"
)

ddos_seen = ddos_check["_merge"] == "both"

print("DDoS overlap:", round(ddos_seen.mean() * 100, 2), "%")

mixed_model = RandomForestClassifier(random_state=42, n_jobs=-1)
mixed_model.fit(X_mixed_train, y_mixed_train)

# --------------------------------------------------------------
# both models predicting ddos eval rows
ddos_pred = new_model.predict(X_test) 
mixed_ddos_pred = mixed_model.predict(X_test)

# --------------------------------------------------------------
scan_pred = new_model.predict(X_scan_test)
mixed_scan_pred = mixed_model.predict(X_scan_test)

# --------------------------------------------------------------


unseen_mask = ~seen_before.to_numpy()

print("Unseen PortScan rows:", unseen_mask.sum())

print(confusion_matrix(
    y_scan_test.to_numpy()[unseen_mask],
    mixed_scan_pred[unseen_mask],
    labels=[0, 1]
))

print("\nDDoS evaluation — original model:")
print(confusion_matrix(y_test, ddos_pred, labels=[0, 1]))

print("\nDDoS evaluation — mixed model:")
print(confusion_matrix(y_test, mixed_ddos_pred, labels=[0, 1]))

print("\nPortScan evaluation — original model:")
print(confusion_matrix(y_scan_test, scan_pred, labels=[0, 1]))

print("\nPortScan evaluation — mixed model:")
print(confusion_matrix(y_scan_test, mixed_scan_pred, labels=[0, 1]))
