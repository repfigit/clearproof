"""Encrypted write-ahead transaction identity. Source approval and finality remain writer responsibilities."""

import hashlib
import re
from typing import Literal

from eth_account import Account
from eth_account.typed_transactions import TypedTransaction
from hexbytes import HexBytes
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from pydantic import Field, model_validator
from web3 import Web3

from src.protocol.canonical import record_digest
from src.protocol.transfer import Address, Epoch, Hex32, Record
from src.storage.pilot import PilotStore, RecordConflict

_PRINTABLE_ASCII_RE = re.compile(r"^[ -~]{1,256}$")


class PublicationBinding(Record):
    receipt_id: Hex32
    statement_id: Hex32
    phase: Literal["publish", "mirror"]
    chain_id: int = Field(strict=True, ge=1, le=2**53 - 1)
    registry: Address
    sender: Address
    calldata_digest: Hex32
    plan_digest: Hex32
    runtime_sha256: Hex32
    expires_at: Epoch

    @model_validator(mode="after")
    def nonzero(self):
        if int(self.registry, 16) == 0 or int(self.sender, 16) == 0:
            raise ValueError("Publication requires configured registry and sender")
        return self


def signed_identity(binding: PublicationBinding, raw: bytes) -> tuple[str, int]:
    """Bounded EIP-1559 profile, exact destination/calldata, no transferred value."""
    if type(raw) is not bytes or not 1 <= len(raw) <= 16384 or raw[0] != 2:
        raise ValueError("Publication requires a bounded signed type-2 transaction")
    try:
        transaction = TypedTransaction.from_bytes(HexBytes(raw)).as_dict()
        sender = Account.recover_transaction(raw).lower()
    except Exception:
        raise ValueError("Invalid signed publication transaction") from None
    nonce = transaction["nonce"]
    if (
        transaction["chainId"] != binding.chain_id
        or sender != binding.sender
        or bytes(transaction["to"]).hex() != binding.registry[2:]
        or transaction["value"] != 0
        or hashlib.sha256(transaction["data"]).hexdigest() != binding.calldata_digest
        or not 0 <= nonce <= 2**53 - 1
    ):
        raise ValueError("Signed transaction does not match the approved publication binding")
    return bytes(Web3.keccak(raw)).hex(), nonce


class PublicationJournal:
    """Operator-only persistence, never an authority for source approval or chain inclusion."""

    def __init__(self, db, cipher, principal):
        self.store = PilotStore(db, cipher, principal)
        self.principal, self.cipher = principal, cipher

    def _require(self):
        for role in ("tenant:admin", "evidence:decrypt", "proof:inspect"):
            self.principal.require(role)

    async def reserve(self, binding: PublicationBinding, raw: bytes, *, now: int) -> str:
        self._require()
        binding = PublicationBinding.model_validate(binding)
        if type(now) is not int or not 0 <= now < binding.expires_at:
            raise ValueError("Publication intent is not current")
        transaction_hash, nonce = signed_identity(binding, raw)
        identity = record_digest(
            "clearproof/publication-intent/v1",
            {
                "tenant_id": self.store.tenant_id,
                "binding": binding.model_dump(mode="json"),
                "transaction_hash": transaction_hash,
            },
        )
        value = {
            "binding": binding.model_dump(mode="json"),
            "transaction_hash": transaction_hash,
            "raw_chunks": [raw.hex()[i : i + 4096] for i in range(0, len(raw) * 2, 4096)],
        }
        async with self.store.transaction() as tx:
            receipt = await tx.get("receipt", binding.receipt_id)
            if (
                receipt is None
                or record_digest("clearproof/local-authorization/v1", receipt) != binding.receipt_id
                or receipt.get("tenant_id") != tx.tenant_id
                or receipt.get("outcome") != "ALLOW"
                or binding.expires_at > receipt["expires_at"]
                or await tx.consumed_proof_id(receipt["nullifier"]) != receipt["proof_id"]
            ):
                raise ValueError("Publication requires an existing consumed receipt")
            existing = await self._row(tx, identity)
            if existing:
                if await self._open(identity, existing) != value:
                    raise RecordConflict("Publication intent differs from retained transaction")
                if existing["abandoned_at"] is not None:
                    raise RecordConflict("Publication intent was previously abandoned")
                return identity
            sealed = await self.cipher.aseal(tx.tenant_id, "publication-intent", identity, 1, value)
            try:
                await tx._conn.execute(
                    "INSERT INTO pilot_publications "
                    "(tenant_id,intent_id,receipt_id,phase,chain_id,sender,nonce,key_id,content_tag,"
                    "cipher_nonce,ciphertext) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        tx.tenant_id,
                        identity,
                        binding.receipt_id,
                        binding.phase,
                        binding.chain_id,
                        binding.sender,
                        nonce,
                        sealed["key_id"],
                        sealed["content_tag"],
                        sealed["nonce"],
                        sealed["ciphertext"],
                    ),
                )
            except UniqueViolation:
                raise RecordConflict("Publication phase or account nonce is already reserved") from None
        return identity

    async def _row(self, tx, identity):
        # Validate selectors even for read-only reconciliation of expired intents.
        if type(identity) is not str or len(identity) != 64 or any(c not in "0123456789abcdef" for c in identity):
            raise ValueError("Expected canonical publication intent ID")
        async with tx._conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                "SELECT * FROM pilot_publications WHERE tenant_id=%s AND intent_id=%s", (tx.tenant_id, identity)
            )
            return await cur.fetchone()

    async def _open(self, identity, row):
        value = await self.cipher.aopen(
            self.store.tenant_id, "publication-intent", identity, {**row, "nonce": row["cipher_nonce"], "revision": 1}
        )
        binding = PublicationBinding.model_validate(value["binding"])
        raw = bytes.fromhex("".join(value["raw_chunks"]))
        transaction_hash, nonce = signed_identity(binding, raw)
        expected = record_digest(
            "clearproof/publication-intent/v1",
            {
                "tenant_id": self.store.tenant_id,
                "binding": binding.model_dump(mode="json"),
                "transaction_hash": transaction_hash,
            },
        )
        if (
            identity != expected
            or value["transaction_hash"] != transaction_hash
            or nonce != row["nonce"]
            or binding.receipt_id != row["receipt_id"]
            or binding.phase != row["phase"]
            or binding.chain_id != row["chain_id"]
            or binding.sender != row["sender"]
        ):
            raise ValueError("Retained publication binding is inconsistent")
        return value

    async def inspect(self, identity):
        self._require()
        async with self.store.transaction() as tx:
            row = await self._row(tx, identity)
            if row is None:
                return None
            value = await self._open(identity, row)
            return {
                "intent_id": identity,
                "binding": value["binding"],
                "transaction_hash": value["transaction_hash"],
                "broadcast_claimed": row["broadcast_claimed"],
                "broadcast_attempts": row["broadcast_attempts"],
                "account_nonce": row["nonce"],
                "abandoned_at": row["abandoned_at"],
                "abandoned_reason": row["abandoned_reason"],
                "abandoned_observation_id": row["abandoned_observation_id"],
                "chain_outcome": "not-established",
            }

    async def _abandon_unbroadcast(
        self,
        identity: str,
        *,
        observation_id: str,
        reason: str = "expired_unbroadcast",
        capability: object,
    ) -> dict:
        """Internal abandonment path gated on a live, RPC-verified chain-absence observation."""
        from src.storage.publication_history import _ABANDONMENT_CAPTURE_CAPABILITY, PublicationHistory

        if capability is not _ABANDONMENT_CAPTURE_CAPABILITY:
            raise PermissionError("Publication abandonment requires verified chain reconciliation")
        self._require()
        if (
            type(observation_id) is not str
            or len(observation_id) != 64
            or any(c not in "0123456789abcdef" for c in observation_id)
        ):
            raise ValueError("Expected canonical publication observation ID")
        if type(reason) is not str or not _PRINTABLE_ASCII_RE.fullmatch(reason):
            raise ValueError("Abandonment reason must be 1-256 printable ASCII characters")
        async with self.store.transaction() as tx:
            row = await self._row(tx, identity)
            if row is None:
                raise ValueError("Publication intent is unavailable")
            value = await self._open(identity, row)
            binding = PublicationBinding.model_validate(value["binding"])
            if row["abandoned_at"] is not None:
                return {
                    "intent_id": identity,
                    "status": "abandoned",
                    "abandoned_at": row["abandoned_at"],
                    "abandoned_reason": row["abandoned_reason"],
                    "abandoned_observation_id": row["abandoned_observation_id"],
                    "account_nonce": row["nonce"],
                }
            if row["broadcast_claimed"] or row["broadcast_attempts"] != 0:
                raise RecordConflict("Cannot abandon a publication intent that was already claimed for broadcast")
            async with tx._conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    "SELECT * FROM pilot_publication_observations "
                    "WHERE tenant_id=%s AND intent_id=%s ORDER BY sequence DESC LIMIT 1",
                    (tx.tenant_id, identity),
                )
                obs_row = await cur.fetchone()
            if obs_row is None or obs_row["observation_id"] != observation_id:
                raise ValueError("Abandonment requires the latest retained publication observation")
            observed = await PublicationHistory(self)._open(obs_row)
            obs = observed["observation"]
            observed_at = observed["observed_at"]
            if obs.get("abandonment_verified") is not True:
                raise RecordConflict("Abandonment requires a verified not-found chain observation")
            if observed_at < binding.expires_at:
                raise RecordConflict("Cannot abandon a publication intent before its validity expires")
            nonce_latest = obs["sender_nonce_latest"]
            nonce_pending = obs["sender_nonce_pending"]
            if nonce_latest > row["nonce"] or nonce_pending > row["nonce"]:
                raise RecordConflict(
                    "Cannot abandon a publication intent whose account nonce is already used or pending"
                )
            await tx._conn.execute(
                "UPDATE pilot_publications "
                "SET abandoned_at=%s, abandoned_reason=%s, abandoned_observation_id=%s "
                "WHERE tenant_id=%s AND intent_id=%s AND NOT broadcast_claimed "
                "AND broadcast_attempts=0 AND abandoned_at IS NULL",
                (observed_at, reason, observation_id, tx.tenant_id, identity),
            )
            return {
                "intent_id": identity,
                "status": "abandoned",
                "abandoned_at": observed_at,
                "abandoned_reason": reason,
                "abandoned_observation_id": observation_id,
                "account_nonce": row["nonce"],
            }

    async def broadcast_once(self, identity, *, revalidate, send_raw):
        """Claim before RPC. Any lost response remains uncertain; no implicit retry or fee replacement."""
        return await self._broadcast(identity, expected_attempts=0, revalidate=revalidate, send_raw=send_raw)

    async def rebroadcast_once(self, identity, *, expected_attempts: int, revalidate, send_raw):
        """Explicit recovery of identical bytes only; caller must establish fresh missing-transaction preconditions."""
        if type(expected_attempts) is not int or not 1 <= expected_attempts <= 2:
            raise ValueError("Recovery requires attempt 1 or 2; at most three broadcasts are permitted")
        return await self._broadcast(
            identity, expected_attempts=expected_attempts, revalidate=revalidate, send_raw=send_raw
        )

    async def _broadcast(self, identity, *, expected_attempts, revalidate, send_raw):
        self._require()
        observed = await self.inspect(identity)
        if observed is None:
            raise ValueError("Publication intent is unavailable")
        if observed["abandoned_at"] is not None:
            raise RecordConflict("Publication intent was abandoned")
        if observed["broadcast_attempts"] != expected_attempts:
            raise RecordConflict("Publication was already claimed; reconcile its transaction hash")
        # Independent writer rechecks source evidence, destination/code, clock and chain state here.
        await revalidate(PublicationBinding.model_validate(observed["binding"]))
        async with self.store.transaction() as tx:
            row = await self._row(tx, identity)
            value = await self._open(identity, row)
            if row["abandoned_at"] is not None:
                raise RecordConflict("Publication intent was abandoned")
            if row["broadcast_attempts"] != expected_attempts:
                raise RecordConflict("Publication was already claimed; reconcile its transaction hash")
            await tx._conn.execute(
                "UPDATE pilot_publications SET broadcast_claimed=true,broadcast_attempts=%s "
                "WHERE tenant_id=%s AND intent_id=%s",
                (expected_attempts + 1, tx.tenant_id, identity),
            )
            raw = bytes.fromhex("".join(value["raw_chunks"]))
        # The committed claim survives a crash before or after this call. Never clear it on an exception.
        result = await send_raw(raw)
        if bytes(HexBytes(result)).hex() != value["transaction_hash"]:
            raise ValueError("RPC did not confirm the retained transaction hash; reconcile before proceeding")
        return value["transaction_hash"]
