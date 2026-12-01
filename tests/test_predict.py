from predict import predict_flow
import pytest

@pytest.fixture
def valid_flow():
    return {
        "Flow Duration": 1000,
        "Total Fwd Packets": 2,
        "Total Backward Packets": 1,
        "Total Length of Fwd Packets": 60,
        "Total Length of Bwd Packets": 40,
        "Flow Bytes/s": 100000,
        "Flow Packets/s": 3000
    }

def test_valid_flow(valid_flow):

    result = predict_flow(valid_flow)

    assert isinstance(result, dict)
    assert result["prediction"] in [0, 1]
    assert 0 <= result["attack_score"] <= 1



#this just tests whether predict_flow tests in predict.py work or no, nothing more
@pytest.mark.parametrize("value", [
    -1,
    True,
    "hello",
    float("inf"),
    float("nan")
])
def test_invalid_packets(valid_flow, value):
    valid_flow["Total Fwd Packets"] = value

    with pytest.raises(ValueError):
        predict_flow(valid_flow)


#this tests missing features test in the predict.py in the dictionry
def test_missing_feature(valid_flow):
    del valid_flow["Flow Packets/s"]

    with pytest.raises(ValueError, match="missing features"):
        predict_flow(valid_flow)