import joblib
import pandas as pd
import math

model = joblib.load("models/vigil_rf.joblib")

features = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s"
]

def predict_flow(flow):
    missing = set(features) - set(flow)

    if missing:
        raise ValueError(f"missing features: {missing}")

    for feature in features:
        value = flow[feature]

        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{feature} must be a number")

        if not math.isfinite(value):
            raise ValueError(f"{feature} must be finite")

        if value < 0:
            raise ValueError(f"{feature} cannot be negative")

    sample = pd.DataFrame([flow], columns=features)

    prediction = int(model.predict(sample)[0])

    probabilities = model.predict_proba(sample)[0]
    attack_index = list(model.classes_).index(1)
    attack_score = float(probabilities[attack_index])

    return {
        "prediction": prediction,
        "attack_score": attack_score
    }

if __name__ == "__main__":
    flow = {
        "Flow Duration": 1000,
        "Total Fwd Packets": 2,
        "Total Backward Packets": 1,
        "Total Length of Fwd Packets": 60,
        "Total Length of Bwd Packets": 40,
        "Flow Bytes/s": 100000,
        "Flow Packets/s": 3000
    }

    result = predict_flow(flow)
    print(result)