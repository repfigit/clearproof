"""Policy intent: a listed wallet can never obtain pilot sanctions non-membership evidence.

Thin on cryptography, thick on intent. The pilot-transfer-v3 sanctions tree holds raw
addresses (no hashing, no ENS), so screening is about the exact listed wallet. Passing
these scenarios is an implementation check, not legal-compliance assurance.
"""

import pytest

from scripts.build_sanctions_tree import normalize_address
from src.registry.pilot_sanctions import PilotSanctionsTree

# Synthetic listed wallets, as a feed might spell them.
LISTED_WALLETS = ["0x" + "A1" * 20, "0x" + "b2" * 20, "0x" + "C3" * 20]

# Synthetic, unlisted counterparty wallets.
CLEAN_WALLET = "0x" + "12" * 20
OTHER_CLEAN_WALLET = "0x" + "fe" * 20


@pytest.fixture(scope="module")
def tree() -> PilotSanctionsTree:
    listed = sorted({normalize_address(address) for address in LISTED_WALLETS})
    return PilotSanctionsTree(listed, depth=8)


def test_listed_wallet_cannot_obtain_non_membership_evidence(tree):
    for listed in tree.addresses:
        with pytest.raises(ValueError, match="present in sanctions tree"):
            tree.gap(listed)


@pytest.mark.parametrize("wallet", [CLEAN_WALLET, OTHER_CLEAN_WALLET])
def test_unlisted_wallet_gets_evidence_bracketed_by_adjacent_entries(tree, wallet):
    gap = tree.gap(wallet)
    assert int(gap["left_key"]) < int(wallet, 16) < int(gap["right_key"])
    # Adjacent leaves: the evidence cannot skip a listed wallet in between.
    left_index = int("".join(map(str, reversed(gap["left_indices"]))), 2)
    right_index = int("".join(map(str, reversed(gap["right_indices"]))), 2)
    assert right_index == left_index + 1


def test_screening_uses_exact_raw_addresses_only(tree):
    """Names and non-canonical spellings are never resolved; the publisher must normalize first."""
    listed = tree.addresses[0]
    for spelling in (listed.upper().replace("0X", "0x"), "vitalik.eth", listed[2:]):
        with pytest.raises(ValueError, match="canonical raw EVM address"):
            tree.gap(spelling)


def test_published_list_rebuilds_the_same_root(tree):
    """Auditors can re-derive the screening root from the public address list."""
    assert PilotSanctionsTree.from_artifact(tree.artifact(), depth=8).root == tree.root
