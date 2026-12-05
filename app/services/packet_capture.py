"""CICIDS2017-compatible flow feature extraction for live metadata."""

from __future__ import annotations

import logging
import math
import statistics
import hashlib
from collections import defaultdict
from dataclasses import dataclass, field
from queue import Empty, Full, Queue
from threading import Event
from time import monotonic
from typing import Any, Iterable

logger = logging.getLogger(__name__)

FEATURE_NAMES = (
    "Destination Port", "Flow Duration", "Total Fwd Packets",
    "Total Length of Fwd Packets", "Fwd Packet Length Max",
    "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean",
    "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Total",
    "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max",
    "Bwd IAT Min", "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s",
    "Bwd Packets/s", "Min Packet Length", "Max Packet Length",
    "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "FIN Flag Count", "PSH Flag Count", "ACK Flag Count", "Average Packet Size",
    "Subflow Fwd Bytes", "Init_Win_bytes_forward", "Init_Win_bytes_backward",
    "act_data_pkt_fwd", "min_seg_size_forward", "Active Mean", "Active Max",
    "Active Min", "Idle Mean", "Idle Max", "Idle Min",
)


def _stats(values: list[float]) -> tuple[float, float, float, float]:
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    return (
        min(values),
        max(values),
        statistics.fmean(values),
        statistics.stdev(values) if len(values) > 1 else 0.0,
    )


@dataclass
class FlowFeatureAccumulator:
    """Accumulate packet metadata and emit all 52 model features.

    Packet dictionaries must contain ``timestamp``, ``length`` and
    ``direction`` (``fwd`` or ``bwd``). Optional TCP flags and header/window
    values are used when present. No payload is accepted or retained.
    """

    destination_port: int = 0
    _packets: list[dict[str, float | str]] = field(default_factory=list)

    def add_packet(self, packet: dict[str, Any]) -> None:
        required = {"timestamp", "length", "direction", "dst_port", "header_length", "window", "tcp_flags"}
        missing = required - packet.keys()
        if missing:
            raise ValueError(f"packet metadata missing required fields: {', '.join(sorted(missing))}")
        try:
            timestamp = float(packet["timestamp"])
            length = float(packet["length"])
            header_length = float(packet["header_length"])
            window = float(packet["window"])
            destination_port = int(packet["dst_port"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("packet metadata has invalid numeric fields") from exc
        if not all(math.isfinite(value) for value in (timestamp, length, header_length, window)):
            raise ValueError("packet metadata values must be finite")
        if length < 0 or header_length < 0 or window < 0:
            raise ValueError("packet lengths and window cannot be negative")
        if not 0 <= destination_port <= 65535:
            raise ValueError("destination port must be between 0 and 65535")
        direction = str(packet["direction"]).lower()
        if direction not in {"fwd", "bwd"}:
            raise ValueError("packet direction must be fwd or bwd")
        if not isinstance(packet["tcp_flags"], str):
            raise ValueError("tcp_flags must be a string")
        self.destination_port = destination_port
        self._packets.append({
            "timestamp": timestamp,
            "length": length,
            "direction": direction,
            "header": header_length,
            "window": window,
            "flags": packet["tcp_flags"].upper(),
        })

    def features(self) -> dict[str, float]:
        if not self._packets:
            raise ValueError("at least one packet is required to build flow features")
        packets = sorted(self._packets, key=lambda item: float(item["timestamp"]))
        fwd = [p for p in packets if p["direction"] == "fwd"]
        bwd = [p for p in packets if p["direction"] == "bwd"]
        lengths = [float(p["length"]) for p in packets]
        fwd_lengths = [float(p["length"]) for p in fwd]
        bwd_lengths = [float(p["length"]) for p in bwd]
        duration = max(float(packets[-1]["timestamp"]) - float(packets[0]["timestamp"]), 0.0)
        all_iat = [float(b["timestamp"]) - float(a["timestamp"]) for a, b in zip(packets, packets[1:])]
        fwd_iat = [float(b["timestamp"]) - float(a["timestamp"]) for a, b in zip(fwd, fwd[1:])]
        bwd_iat = [float(b["timestamp"]) - float(a["timestamp"]) for a, b in zip(bwd, bwd[1:])]
        fmin, fmax, fmean, fstd = _stats(fwd_lengths)
        bmin, bmax, bmean, bstd = _stats(bwd_lengths)
        pmin, pmax, pmean, pstd = _stats(lengths)
        imin, imax, imean, istd = _stats(all_iat)

        def iat(values: list[float]) -> tuple[float, float, float, float]:
            if not values:
                return 0.0, 0.0, 0.0, 0.0
            return sum(values), statistics.fmean(values), (
                statistics.stdev(values) if len(values) > 1 else 0.0
            ), max(values)

        fit, fim, fis, fimax = iat(fwd_iat)
        bit, bim, bis, bimax = iat(bwd_iat)
        duration_seconds = duration or 1e-9
        headers_fwd = sum(float(p["header"]) for p in fwd)
        headers_bwd = sum(float(p["header"]) for p in bwd)
        result = {
            "Destination Port": float(self.destination_port),
            "Flow Duration": duration * 1_000_000,
            "Total Fwd Packets": float(len(fwd)),
            "Total Length of Fwd Packets": sum(fwd_lengths),
            "Fwd Packet Length Max": fmax, "Fwd Packet Length Min": fmin,
            "Fwd Packet Length Mean": fmean, "Fwd Packet Length Std": fstd,
            "Bwd Packet Length Max": bmax, "Bwd Packet Length Min": bmin,
            "Bwd Packet Length Mean": bmean, "Bwd Packet Length Std": bstd,
            "Flow Bytes/s": sum(lengths) / duration_seconds,
            "Flow Packets/s": len(packets) / duration_seconds,
            "Flow IAT Mean": imean * 1_000_000, "Flow IAT Std": istd * 1_000_000,
            "Flow IAT Max": imax * 1_000_000, "Flow IAT Min": imin * 1_000_000,
            "Fwd IAT Total": fit * 1_000_000, "Fwd IAT Mean": fim * 1_000_000,
            "Fwd IAT Std": fis * 1_000_000, "Fwd IAT Max": fimax * 1_000_000,
            "Fwd IAT Min": min(fwd_iat, default=0.0) * 1_000_000,
            "Bwd IAT Total": bit * 1_000_000, "Bwd IAT Mean": bim * 1_000_000,
            "Bwd IAT Std": bis * 1_000_000, "Bwd IAT Max": bimax * 1_000_000,
            "Bwd IAT Min": min(bwd_iat, default=0.0) * 1_000_000,
            "Fwd Header Length": headers_fwd, "Bwd Header Length": headers_bwd,
            "Fwd Packets/s": len(fwd) / duration_seconds,
            "Bwd Packets/s": len(bwd) / duration_seconds,
            "Min Packet Length": pmin, "Max Packet Length": pmax,
            "Packet Length Mean": pmean, "Packet Length Std": pstd,
            "Packet Length Variance": pstd * pstd,
            "FIN Flag Count": sum("FIN" in str(p["flags"]) for p in packets),
            "PSH Flag Count": sum("PSH" in str(p["flags"]) for p in packets),
            "ACK Flag Count": sum("ACK" in str(p["flags"]) for p in packets),
            "Average Packet Size": pmean, "Subflow Fwd Bytes": sum(fwd_lengths),
            "Init_Win_bytes_forward": float(fwd[0]["window"]) if fwd else 0.0,
            "Init_Win_bytes_backward": float(bwd[0]["window"]) if bwd else 0.0,
            "act_data_pkt_fwd": float(sum(float(p["length"]) > 0 for p in fwd)),
            "min_seg_size_forward": fmin,
            "Active Mean": duration * 1_000_000, "Active Max": duration * 1_000_000,
            "Active Min": duration * 1_000_000, "Idle Mean": 0.0, "Idle Max": 0.0,
            "Idle Min": 0.0,
        }
        features = {name: float(result[name]) for name in FEATURE_NAMES}
        if not all(math.isfinite(value) for value in features.values()):
            raise ValueError("flow feature extraction produced non-finite values")
        return features

    def feature_payload(self) -> dict[str, Any]:
        """Return ordered, schema-tagged values for the backend validation boundary."""
        feature_values = self.features()
        schema_digest = hashlib.sha256("\n".join(FEATURE_NAMES).encode("utf-8")).hexdigest()
        return {
            "schema_version": f"cicids2017-{schema_digest[:16]}",
            "feature_names": list(FEATURE_NAMES),
            "values": feature_values,
        }


def capture_packets(
    interface: str = "",
    packet_filter: str = "",
    *,
    stop_event: Event | None = None,
    queue_size: int = 1000,
) -> Iterable[dict[str, Any]]:
    """Stream bounded metadata from Scapy without retaining packet payloads."""
    if queue_size < 1:
        raise ValueError("queue_size must be positive")
    try:
        from scapy.all import AsyncSniffer
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
    except ImportError as exc:
        raise RuntimeError("packet capture requires the optional scapy dependency") from exc

    packets: Queue[dict[str, Any]] = Queue(maxsize=queue_size)
    stop = stop_event or Event()
    dropped = 0
    last_drop_log = monotonic()

    def convert(packet: Any) -> dict[str, Any]:
        nonlocal dropped, last_drop_log
        network = packet.getlayer(IP) or packet.getlayer(IPv6)
        tcp = packet.getlayer(TCP)
        udp = packet.getlayer(UDP)
        transport = tcp or udp
        timestamp = float(getattr(packet, "time", monotonic()))
        length = float(len(packet))
        network_header_length = (
            float(getattr(network, "ihl", 5) * 4)
            if network is not None and packet.getlayer(IP)
            else 40.0 if network is not None else 0.0
        )
        transport_header_length = (
            float(getattr(tcp, "dataofs", 5) * 4)
            if tcp is not None
            else 8.0 if udp is not None else 0.0
        )
        metadata = {
            "timestamp": timestamp,
            "length": length,
            "direction": "fwd",
            "dst_port": int(transport.dport) if transport is not None else 0,
            "header_length": network_header_length + transport_header_length,
            "window": float(tcp.window) if tcp is not None else 0.0,
            "tcp_flags": str(tcp.flags) if tcp is not None else "",
            "src_ip": str(network.src) if network is not None else None,
            "dst_ip": str(network.dst) if network is not None else None,
            "protocol": "tcp" if tcp is not None else "udp" if udp is not None else "other",
        }
        try:
            packets.put_nowait(metadata)
        except Full:
            dropped += 1
            now = monotonic()
            if now - last_drop_log >= 30:
                logger.warning("Capture queue dropped %d packets due to backpressure", dropped)
                dropped = 0
                last_drop_log = now
        return metadata

    sniffer = AsyncSniffer(
        iface=interface or None,
        filter=packet_filter or None,
        store=False,
        prn=convert,
    )
    sniffer.start()
    try:
        while not stop.is_set():
            try:
                yield packets.get(timeout=0.25)
            except Empty:
                if not sniffer.running:
                    break
    finally:
        if sniffer.running:
            sniffer.stop()
