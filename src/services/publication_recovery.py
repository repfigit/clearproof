"""Persist fresh reconciliation evidence without converting history into current authorization."""

import asyncio

from src.protocol.canonical import record_digest
from src.storage.publication_history import _ABANDONMENT_CAPTURE_CAPABILITY, PublicationHistory


class PublicationRecoveryService:
    def __init__(self, reconciler):
        self.reconciler = reconciler
        self.history = PublicationHistory(reconciler.journal)

    async def observe(self, identity: str, *, now: int):
        # Do not persist a guessed failure when RPC/pin/current-observation validation raises.
        policy = self.reconciler.policy
        observation = await self.reconciler.reconcile(identity, now=now)
        if (
            self.reconciler.policy != policy
            or observation["block_tag"] != policy.block_tag
            or observation["minimum_confirmations"] != policy.minimum_confirmations
        ):
            raise ValueError("Reconciliation policy changed or differs from the observation")
        policy_digest = record_digest("clearproof/publication-chain-policy/v1", policy.model_dump(mode="json"))
        return await self.history.append(identity, observation, policy_digest=policy_digest, observed_at=now)

    async def rebroadcast_missing(self, identity, *, expected_attempts: int, now: int, revalidate):
        """Recover a missing transaction using identical bytes after fresh policy, nonce and simulation checks."""
        async with asyncio.timeout(30):
            return await self._rebroadcast_missing(
                identity, expected_attempts=expected_attempts, now=now, revalidate=revalidate
            )

    async def _rebroadcast_missing(self, identity, *, expected_attempts, now, revalidate):
        import hashlib

        from eth_account.typed_transactions import TypedTransaction
        from hexbytes import HexBytes
        from web3 import Web3

        from src.storage.pilot import RecordConflict

        journal, web3 = self.reconciler.journal, self.reconciler.web3
        journal._require()
        if type(expected_attempts) is not int or not 1 <= expected_attempts <= 2:
            raise ValueError("Expected one of the two remaining recovery attempts")
        retained = await journal.inspect(identity)
        if retained is None or retained["broadcast_attempts"] != expected_attempts:
            raise RecordConflict("Recovery attempt differs from retained journal; inspect it again")

        async def preflight(binding):
            if type(now) is not int or not 0 <= now < binding.expires_at:
                raise ValueError("Publication recovery window has expired")
            policy = self.reconciler.policy
            observed = await self.observe(identity, now=now)
            if observed["observation"]["status"] != "not-found":
                raise RecordConflict("Only a freshly missing transaction can be explicitly rebroadcast")
            await revalidate(binding)
            if self.reconciler.policy != policy:
                raise ValueError("Recovery policy changed during source validation")
            address = Web3.to_checksum_address(binding.registry)
            sender = Web3.to_checksum_address(binding.sender)
            latest = await web3.eth.get_block("latest")
            if not 0 <= now - latest["timestamp"] <= policy.max_block_age:
                raise ValueError("Recovery head is stale or in the future")
            if (
                await web3.eth.chain_id != binding.chain_id
                or hashlib.sha256(await web3.eth.get_code(address, block_identifier=latest["number"])).hexdigest()
                != policy.runtime_sha256
            ):
                raise ValueError("Recovery deployment differs from pinned policy")
            for tag in (latest["number"], "pending"):
                if await web3.eth.get_transaction_count(sender, tag) != retained["account_nonce"]:
                    raise RecordConflict(
                        "Account nonce advanced or has another pending transaction; reconcile manually"
                    )
            async with journal.store.transaction() as tx:
                row = await journal._row(tx, identity)
                value = await journal._open(identity, row)
                raw = bytes.fromhex("".join(value["raw_chunks"]))
            transaction = TypedTransaction.from_bytes(HexBytes(raw)).as_dict()
            await web3.eth.call(
                {"from": sender, "to": address, "data": transaction["data"], "gas": transaction["gas"], "value": 0},
                block_identifier=latest["number"],
            )
            checked = await web3.eth.get_block(latest["number"])
            if checked["hash"] != latest["hash"] or self.reconciler.policy != policy:
                raise ValueError("Recovery chain or policy changed during preflight")

        return await journal.rebroadcast_once(
            identity, expected_attempts=expected_attempts, revalidate=preflight, send_raw=web3.eth.send_raw_transaction
        )

    async def abandon_expired_unbroadcast(
        self, identity: str, *, now: int, reason: str = "expired_unbroadcast"
    ) -> dict:
        """Observe chain absence, verify nonce is unused, and audit-abandon an expired unbroadcast intent."""
        async with asyncio.timeout(30):
            return await self._abandon_expired_unbroadcast(identity, now=now, reason=reason)

    async def _abandon_expired_unbroadcast(self, identity: str, *, now: int, reason: str) -> dict:
        from web3 import Web3

        from src.storage.pilot import RecordConflict
        from src.storage.publication_journal import PublicationBinding

        journal, web3 = self.reconciler.journal, self.reconciler.web3
        journal._require()
        retained = await journal.inspect(identity)
        if retained is None:
            raise ValueError("Publication intent is unavailable")
        if retained["abandoned_at"] is not None:
            return {
                "intent_id": identity,
                "status": "abandoned",
                "abandoned_at": retained["abandoned_at"],
                "abandoned_reason": retained["abandoned_reason"],
                "abandoned_observation_id": retained["abandoned_observation_id"],
                "account_nonce": retained["account_nonce"],
            }
        if retained["broadcast_claimed"] or retained["broadcast_attempts"] != 0:
            raise RecordConflict("Cannot abandon a publication intent that was already claimed for broadcast")
        binding = PublicationBinding.model_validate(retained["binding"])
        if type(now) is not int or now < binding.expires_at:
            raise RecordConflict("Cannot abandon a publication intent before its validity expires")
        policy = self.reconciler.policy
        observation = await self.reconciler.reconcile(identity, now=now)
        if observation["status"] != "not-found":
            raise RecordConflict("Transaction was observed on-chain or pending; reconcile instead of abandoning")
        sender = Web3.to_checksum_address(binding.sender)
        latest = await web3.eth.get_block("latest")
        if (
            not 0 <= now - latest["timestamp"] <= policy.max_block_age
            or latest["number"] < observation["anchor_number"]
        ):
            raise ValueError("Abandonment head is stale, ahead of clock, or behind anchor")
        nonce_latest = await web3.eth.get_transaction_count(sender, latest["number"])
        nonce_pending = await web3.eth.get_transaction_count(sender, "pending")
        checked = await web3.eth.get_block(latest["number"])
        checked_anchor = await web3.eth.get_block(observation["anchor_number"])
        if (
            checked["hash"] != latest["hash"]
            or bytes(checked_anchor["hash"]).hex() != observation["anchor_hash"]
            or self.reconciler.policy != policy
        ):
            raise ValueError("Abandonment observation block or policy changed during nonce check")
        policy_digest = record_digest("clearproof/publication-chain-policy/v1", policy.model_dump(mode="json"))
        persisted_obs = await self.history._append_verified_abandonment(
            identity,
            {
                **observation,
                "sender_nonce_latest": nonce_latest,
                "sender_nonce_pending": nonce_pending,
                "abandonment_verified": True,
            },
            policy_digest=policy_digest,
            observed_at=now,
            capability=_ABANDONMENT_CAPTURE_CAPABILITY,
        )
        return await journal._abandon_unbroadcast(
            identity,
            observation_id=persisted_obs["observation_id"],
            reason=reason,
            capability=_ABANDONMENT_CAPTURE_CAPABILITY,
        )
