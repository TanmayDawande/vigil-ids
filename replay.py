import pandas as pd
from predict import predict_flow, features
from alerts import create_alert, write_alert

df = pd.read_parquet("data/heldout_flows.parquet")

for index, row in df.sample(n=20, random_state=42).iterrows():
    flow = row[features].to_dict()

    result = predict_flow(flow)
    print("flow: ", index)
    print("actual: ", row["Label"])
    print("prediction: ", result["prediction"])
    print("attack score: ", result["attack_score"])

    if(result["prediction"] == 1):
        alert = create_alert(index, flow, result)
        print("[ALERT!] Suspicious traffic detected")
        write_alert(alert)

    print("----------------------------------------------------------")