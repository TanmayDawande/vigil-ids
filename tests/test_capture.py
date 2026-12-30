from capture import extract_features
import capture
from scapy.all import IP, TCP, Raw


def test_extract_features():
    sample = {
        "fwd_packets": 3,
        "bwd_packets": 2,
        "fwd_bytes": 100,
        "bwd_bytes": 400,
        "first_seen": 1000.0,
        "last_seen": 1000.5
    }

    result = extract_features(sample)

    assert result["Flow Duration"] == 500000
    assert result["Total Fwd Packets"] == 3
    assert result["Total Backward Packets"] == 2
    assert result["Total Length of Fwd Packets"] == 100
    assert result["Total Length of Bwd Packets"] == 400
    assert result["Flow Bytes/s"] == 1000
    assert result["Flow Packets/s"] == 10


def test_zero_duration():
    sample = {
        "fwd_packets": 1,
        "bwd_packets": 0,
        "fwd_bytes": 100,
        "bwd_bytes": 0,
        "first_seen": 1000.0,
        "last_seen": 1000.0
    }

    result = extract_features(sample)

    assert result is None


def test_bidirectional_flow(monkeypatch):
    monkeypatch.setattr(capture, "active_flows", {})

    packet1 = IP(bytes(IP(src="192.168.1.10", dst="192.168.1.20") / TCP(sport=5000, dport=443, flags="PA") / Raw(b"hello")))

    packet2 = IP(bytes(IP(src="192.168.1.20", dst="192.168.1.10")/ TCP(sport=443, dport=5000, flags="PA")/ Raw(b"world")))

    packet3 = IP(bytes(IP(src="192.168.1.10", dst="192.168.1.20")/ TCP(sport=5000, dport=443, flags="PA")/ Raw(b"bye")))

    packet1.time = 1000.0
    packet2.time = 1000.25
    packet3.time = 1000.5

    capture.process_packet(packet1)
    capture.process_packet(packet2)
    capture.process_packet(packet3)

    assert len(capture.active_flows) == 1

    key = ("192.168.1.10", "192.168.1.20", 5000, 443, 6)
    stats = capture.active_flows[key]

    assert stats["fwd_packets"] == 2
    assert stats["bwd_packets"] == 1
    assert stats["fwd_bytes"] == 8
    assert stats["bwd_bytes"] == 5
    assert stats["first_seen"] == 1000.0
    assert stats["last_seen"] == 1000.5
    
def test_idle_timeout(monkeypatch):
    monkeypatch.setattr(capture, "active_flows", {"flow_A": {"last_seen": 1000.0},"flow_B": {"last_seen": 1005.0}})

    assert capture.expired_flows_timeout(1009) == []

    assert capture.expired_flows_timeout(1010) == ["flow_A"]

    assert capture.expired_flows_timeout(1015) == ["flow_A", "flow_B"]

def test_finalize_expired_flows(monkeypatch, capsys):
    monkeypatch.setattr(capture, "active_flows", {
        "flow_C": {
            "fwd_packets": 1, "bwd_packets": 0,
            "fwd_bytes": 100, "bwd_bytes": 0,
            "first_seen": 1000.0, "last_seen": 1000.5
        }
    })

    capture.finalize_expired_flows(1010.49)
    assert "flow_C" in capture.active_flows

    capture.finalize_expired_flows(1010.50)
    assert "flow_C" not in capture.active_flows
    
    captured = capsys.readouterr()
    assert "expired flow: flow_C" in captured.out

    capture.finalize_expired_flows(1011.50)
    captured_again = capsys.readouterr()
    assert "expired flow: flow_C" not in captured_again.out

def test_zero_duration_expired_flow(monkeypatch, capsys):
    monkeypatch.setattr(capture, "active_flows", {
        "flow_zero": {
            "fwd_packets": 1, "bwd_packets": 0,
            "fwd_bytes": 40, "bwd_bytes": 0,
            "first_seen": 1000.0, "last_seen": 1000.0
        }
    })

    capture.finalize_expired_flows(1010.0)
    assert "flow_zero" not in capture.active_flows

    captured = capsys.readouterr()
    assert captured.out == ""