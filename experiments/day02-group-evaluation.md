**group-aware evaluation**

used `GroupShuffleSplit` with groups based on the seven selected feature values to prevent identical feature combinations from appearing in both training and testing.

training rows: 354,042  
testing rows: 82,817  
overlapping groups: 0

**confusion matrix:**
```text
[[42485, 15],
 [   35, 40282]]
```

attack recall: 99.91%  
false positive rate: 0.035%

ddos: 25,640 detected, 29 missed  
portscan: 14,642 detected, 6 missed

**limitation:**

both partitions still originate from the same source captures. independent-capture generalization has not been established.