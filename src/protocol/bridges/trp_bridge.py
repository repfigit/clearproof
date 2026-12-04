"""Explicit local bilateral TRP-shaped profile for pilot-transfer-v3 records.

Use build_pilot_request only with the matching local counterparty simulator;
that profile validates encrypted identity semantics without claiming live TRP
interoperability. The legacy 16-signal TRP body builder (``build_trp_request`` /
``parse_trp_request``) was removed with the retired legacy profile.
"""

from __future__ import annotations

__all__ = ["TRPBridge"]


class TRPBridge:
    """Separately versioned local bilateral exchange boundary."""

    @staticmethod
    def build_pilot_request(record: dict, receipt: dict) -> dict:
        from src.protocol.bridges.pilot_bilateral import build_pilot_request

        return build_pilot_request(record, receipt)
