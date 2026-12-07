**objective**

build a feature extraction pipeline capable of converting real network packets into the seven features required by the trained random forest.

**implementation**

- integrated Scapy for live IPv4 TCP packet capture.
- implemented five-tuple-based bidirectional flow tracking.
- accumulated forward and backward packet counts and payload lengths.
- tracked first and last packet timestamps.
- calculated flow duration in microseconds and traffic rates per second.
- separated feature extraction from packet processing.
- handled zero-duration flows to prevent invalid rate calculations.

**testing**

added three automated tests:

- feature extraction accuracy using known flow statistics.
- zero-duration flow handling.
- bidirectional packet tracking using synthetic Scapy packets.

all 10 tests passed, including the seven existing inference tests.

**limitations**

- currently supports only IPv4 TCP traffic.
- forward direction is determined by the first observed packet.
- flows are processed after the capture session ends.
- flow expiration and connection termination are not yet implemented.
- feature compatibility with CICFlowMeter requires further validation.
- live model inference and alert generation are not yet integrated.

**conclusion**

vigil can now capture real network packets, aggregate bidirectional flow statistics and calculate all seven required ML features. the initial implementation has been tested successfully.