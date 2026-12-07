from scapy.all import sniff, IP, TCP
import os

active_flows = {}
def process_packet(packet):

    if IP in packet and TCP in packet:

        ip = packet[IP]
        tcp = packet[TCP]
        payload_bytes = ip.len - ip.ihl * 4 - tcp.dataofs * 4
        packet_time = packet.time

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


if __name__ == "__main__":
    os.system('cls' if os.name == 'nt' else 'clear')
    sniff(
        filter="ip and tcp",
        prn=process_packet,
        count=20,
        timeout=30,
        store=False
    )
    for key, value in active_flows.items():
        features = extract_features(value)

        if features is not None:
            print("flow:", key)
            for key_a, value_a in features.items():
                print(key_a, ":", value_a)
            print("--------------------------------")
        
