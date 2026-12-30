import threading
import time

active_flows = 0

lock = threading.Lock()


def worker():
    with lock:
        active_flows += 1

def worker2():
    with lock:
        active_flows -= 1


thread1 = threading.Thread(target=worker)
thread2 = threading.Thread(target=worker2)

thread1.start()
thread2.start()

thread1.join()
thread2.join()

print(active_flows)

print("program finished")