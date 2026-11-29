from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
import pandas as pd
from sklearn.metrics import confusion_matrix
import numpy as np
import matplotlib.pyplot as plt

file_path = "data/clean.parquet"
df = pd.read_parquet(file_path)
print(df.shape)
print(df.head())
print(df.columns.tolist())


ddos = df[df["source_file"] ==
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"]

portscan = df[df["source_file"] ==
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"]

print(ddos.shape)
print(portscan.shape)

print(ddos["attack"].value_counts())
print(portscan["attack"].value_counts())


features = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s"
]

X = ddos[features]
y = ddos["Label"]

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

new_model = RandomForestClassifier(random_state=42, n_jobs=-1)
new_model.fit(X_train, y_train)
predictions = new_model.predict(X_test)

print("The confusion matrix is: ")
cm = confusion_matrix(y_test, predictions, labels=[0, 1])
print(cm)

tn, fp, fn, tp = cm.ravel()


portscan_predictions = new_model.predict(portscan[features])
cm_portscan = confusion_matrix(portscan["Label"], portscan_predictions, labels=[0, 1])
print("PortScan confusion matrix:")
print(cm_portscan)

importances = pd.Series(
    new_model.feature_importances_,
    index=features
).sort_values(ascending=False)

print("\nFeature importance:")
print(importances)

importances.sort_values().plot(kind="barh")


feature = "Total Length of Fwd Packets"

benign_values = X_train.loc[y_train == 0, feature]
ddos_values = X_train.loc[y_train == 1, feature]
portscan_values = portscan.loc[portscan["Label"] == 1, feature]

summary = pd.DataFrame({
    "Training benign": benign_values.describe(),
    "Training DDoS": ddos_values.describe(),
    "PortScan attacks": portscan_values.describe()
})

print(summary.round(2))

plt.title("Random Forest Feature Importance")
plt.xlabel("Importance")
plt.tight_layout()
plt.show()