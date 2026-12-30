from scapy.all import sniff, IP, TCP
import os
import threading
import time

active_flows = {}
lock = threading.Lock()
stop_event = threading.Event()


def process_packet(packet):

    if IP in packet and TCP in packet:

        ip = packet[IP]
        tcp = packet[TCP]
        payload_bytes = ip.len - ip.ihl * 4 - tcp.dataofs * 4
        packet_time = packet.time
        finalize_expired_flows(packet_time)

        source_ip = ip.src
        destination_ip = ip.dst
        source_port = tcp.sport
        destination_port = tcp.dport
        protocol = ip.proto
        

        flow_key = (
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            protocol
        )

        reverse_key = (
            destination_ip,
            source_ip,
            destination_port,
            source_port,
            protocol
        )
        with lock:
            if flow_key in active_flows:
                active_flows[flow_key]["fwd_packets"] += 1
                active_flows[flow_key]["fwd_bytes"] += payload_bytes
                active_flows[flow_key]["last_seen"] = packet_time

            elif reverse_key in active_flows:
                active_flows[reverse_key]["bwd_packets"] += 1
                active_flows[reverse_key]["bwd_bytes"] += payload_bytes
                active_flows[reverse_key]["last_seen"] = packet_time

            else:
                active_flows[flow_key] = {
                    "fwd_packets": 1,
                    "bwd_packets": 0,
                    "fwd_bytes": payload_bytes,
                    "bwd_bytes": 0,
                    "first_seen": packet_time,
                    "last_seen": packet_time
                }

def extract_features(value):
    fwd_packets = value["fwd_packets"]
    bwd_packets = value["bwd_packets"]
    fwd_bytes = value["fwd_bytes"]
    bwd_bytes = value["bwd_bytes"]
    duration = int((value["last_seen"] - value["first_seen"]) * 1000000)
    duration_sec = duration / 1000000
    if duration > 0:
        flow_bytes_s = (fwd_bytes + bwd_bytes)/duration_sec
        flow_packet_s = (fwd_packets + bwd_packets)/duration_sec
    else:
        return None

    return {
        "Flow Duration": duration,
        "Total Fwd Packets": fwd_packets,
        "Total Backward Packets": bwd_packets,
        "Total Length of Fwd Packets": fwd_bytes,
        "Total Length of Bwd Packets": bwd_bytes,
        "Flow Bytes/s": flow_bytes_s,
        "Flow Packets/s": flow_packet_s
    }

def expired_flows_timeout(current_time, timeout=10):
    expired_flow_keys = []
    for key, value in active_flows.items():
        idle_duration = current_time - value["last_seen"]
        if(idle_duration>=timeout):
            expired_flow_keys.append(key)

    return expired_flow_keys

def finalize_expired_flows(current_time):
    lst = []
    with lock:
        expired_keys = expired_flows_timeout(current_time)
        for key in expired_keys:
            lst.append((key, active_flows.pop(key)))
            
    for key, value in lst:
        features = extract_features(value)
        if features is not None:
            print("expired flow:", key)
            for key_a, value_a in features.items():
                print(key_a, ":", value_a)

            print("--------------------------------")

def check_expired_flows():
    while not stop_event.is_set():
            finalize_expired_flows(time.time())
            time.sleep(1)



if __name__ == "__main__":
    os.system('cls' if os.name == 'nt' else 'clear')
    def sniff_worker():
            sniff(
                filter="ip and tcp",
                prn=process_packet,
                timeout=60,
                store=False
            )


    thread1 = threading.Thread(target=sniff_worker)
    thread2 = threading.Thread(target=check_expired_flows)
    

    thread1.start()
    thread2.start()

    thread1.join()
    stop_event.set()
    thread2.join()

    
    for key, value in active_flows.items():
        features = extract_features(value)

        if features is not None:
            print("remaining flow:", key)
            for key_a, value_a in features.items():
                print(key_a, ":", value_a)
            print("--------------------------------")
