"""Tests for the deterministic sanctions address list.

``scripts/build_sanctions_tree.py`` produces ``artifacts/sanctions_tree.json``, a
normalized address list whose ``sorted_addresses`` feed the pilot sanctions tree.
The retired legacy profile's Poseidon tree (root, depth, sentinels) was removed.
"""

import subprocess
import sys
from pathlib import Path

import pytest

from scripts.build_sanctions_tree import (
    BUILD_SCRIPT_VERSION,
    address_list_digest,
    canonical_address_list,
    normalize_address,
)


class TestAddressNormalization:
    def test_lowercase(self):
        assert (
            normalize_address("0xABCDEF1234567890abcdef1234567890ABCDEF12")
            == "0xabcdef1234567890abcdef1234567890abcdef12"
        )

    def test_adds_0x_prefix(self):
        assert normalize_address("abcdef1234567890abcdef1234567890abcdef12").startswith("0x")

    def test_strips_whitespace(self):
        address = "0x8589427373d6d84e98730d7795d8f6f8731fda16"
        assert normalize_address(f"  {address}  ") == address

    @pytest.mark.parametrize("short_or_long", ["0xabc", "0x" + "a" * 39, "0x" + "a" * 41])
    def test_rejects_wrong_length_instead_of_padding(self, short_or_long):
        # Padding or truncating would screen a different wallet than the one listed.
        with pytest.raises(ValueError):
            normalize_address(short_or_long)

    def test_checksummed_and_lowercase_same_result(self):
        """EIP-55 checksummed and lowercase produce identical normalized form."""
        checksummed = "0x8589427373D6D84E98730D7795D8f6f8731FDA16"
        lowered = "0x8589427373d6d84e98730d7795d8f6f8731fda16"
        assert normalize_address(checksummed) == normalize_address(lowered)


class TestAddressList:
    def test_version(self):
        assert BUILD_SCRIPT_VERSION == "2.0.0"

    def test_canonical_list_is_order_independent_and_deduplicated(self):
        addrs = [
            "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "0x0000000000000000000000000000000000000001",
            "0x8589427373D6D84E98730D7795D8f6f8731FDA16",
            "0x8589427373d6d84e98730d7795d8f6f8731fda16",
        ]
        forward = canonical_address_list(addrs)
        assert forward == canonical_address_list(list(reversed(addrs)))
        assert forward == sorted(set(forward)) and len(forward) == 3

    def test_digest_changes_with_membership(self):
        a, b = "0x" + "1" * 40, "0x" + "2" * 40
        assert address_list_digest([a, b]) == address_list_digest([a, b])
        assert address_list_digest([a, b]) != address_list_digest([a])


def test_builder_cli_has_no_depth_option():
    script = Path(__file__).resolve().parents[2] / "scripts/build_sanctions_tree.py"
    help_result = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, timeout=10)
    assert help_result.returncode == 0
    assert b"--depth" not in help_result.stdout
    removed = subprocess.run(
        [sys.executable, str(script), "--offline", "--depth", "20"], capture_output=True, timeout=10
    )
    assert removed.returncode != 0
    assert b"unrecognized arguments: --depth" in removed.stderr
