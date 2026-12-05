import math
import unittest

from app.services.inference import _artifact_descriptor
from app.services.packet_capture import FEATURE_NAMES, FlowFeatureAccumulator


class FlowFeatureAccumulatorTests(unittest.TestCase):
    def test_feature_payload_matches_model_order_and_schema(self):
        accumulator = FlowFeatureAccumulator()
        accumulator.add_packet({
            "timestamp": 10.0,
            "length": 120,
            "direction": "fwd",
            "dst_port": 443,
            "header_length": 40,
            "window": 1024,
            "tcp_flags": "S",
        })
        payload = accumulator.feature_payload()

        self.assertEqual(payload["feature_names"], list(FEATURE_NAMES))
        self.assertEqual(list(payload["values"]), list(FEATURE_NAMES))
        self.assertTrue(all(math.isfinite(value) for value in payload["values"].values()))
        descriptor = _artifact_descriptor()
        if descriptor is not None:
            self.assertEqual(payload["feature_names"], descriptor["feature_names"])
            self.assertEqual(payload["schema_version"], descriptor["feature_schema_version"])

    def test_incomplete_packets_and_empty_flows_are_rejected(self):
        accumulator = FlowFeatureAccumulator()
        with self.assertRaisesRegex(ValueError, "at least one packet"):
            accumulator.features()
        with self.assertRaisesRegex(ValueError, "missing required fields"):
            accumulator.add_packet({"timestamp": 1.0, "length": 64})

    def test_non_finite_packet_metadata_is_rejected(self):
        accumulator = FlowFeatureAccumulator()
        packet = {
            "timestamp": float("nan"),
            "length": 64,
            "direction": "fwd",
            "dst_port": 443,
            "header_length": 40,
            "window": 0,
            "tcp_flags": "",
        }
        with self.assertRaisesRegex(ValueError, "finite"):
            accumulator.add_packet(packet)


if __name__ == "__main__":
    unittest.main()
