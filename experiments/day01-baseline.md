**source files** - 
ddos = "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
portscan = "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"

**mixed_model specifications**
1) model fit
    random_state=42, n_jobs=-1

2) data split
    test_size=0.2, random_state=42

**new_model specifications**
1) model fit
    random_state=42, n_jobs=-1

2) data split
    test_size=0.2, random_state=42

**features**
features = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s"
]

**confusion matrices generated**

DDoS evaluation — original model:
[[19000    14]
 [   19 25584]]

DDoS evaluation — mixed model:
[[19010     4]
 [   27 25576]]

PortScan evaluation — original model:
[[24582    35]
 [18124    15]]

PortScan evaluation — mixed model:
[[24597    20]
 [    3 18136]]

**conclusions and limitations**
The DDoS-trained model transferred poorly to PortScan traffic. Expanding its training data substantially improved PortScan detection on a fixed evaluation subset, with a small change in DDoS performance.


**feature Overlap Investigation**
compared the mixed model's evaluation sets against seven feature combinations from its training data

- portscan evaluation overlap: 56.96% (24,354 / 42,756)
- ddos evaluation overlap: 8.73%
- portscan rows without an exact match: 18,402
- recall on unmatched PortScan attacks: 98.62% (214 / 217)

