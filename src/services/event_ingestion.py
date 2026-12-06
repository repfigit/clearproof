"""Authorized internal event ingestion; provider signature adapters are separate."""

from __future__ import annotations

import json
from typing import Iterable, Literal

from pydantic import Field, model_validator

from src.auth.principal import Principal
from src.protocol.canonical import record_digest
from src.protocol.transfer import Address, Epoch, OpaqueId, Record, UInt128
from src.reconciliation.events import Dimension, SourceEvent, TransferEvent, TransferScope, reconcile
from src.reconciliation.provider_links import ProviderLinkCatalog
from src.reconciliation.queue import QueueItem, QueuePage, QueueRequest
from src.storage.pilot import PilotStore, RecordConflict

IngestionMethod = Literal["internal", "fireblocks", "custody", "bilateral"]
_VALID_INGESTION_METHODS = frozenset({"internal", "fireblocks", "custody", "bilateral"})
_LEGACY_EVIDENCE_SCHEMA_PROVENANCE: dict[str, IngestionMethod] = {
    "clearproof-fireblocks-evidence-v1": "fireblocks",
    "clearproof-custody-webhook-evidence-v1": "custody",
    "clearproof-bilateral-trp-evidence-v3": "bilateral",
    "clearproof-bilateral-trp-inbound-v3": "bilateral",
    "clearproof-local-exchange-evidence-v1": "internal",
}


def validate_provider_authority_bindings(
    authorities: tuple[EventAuthority, ...],
    *,
    required_sources: Iterable[tuple[str, str | None, str | None, str, IngestionMethod]],
) -> None:
    """Fail closed at startup if any configured provider adapter's source authority omits its signed method."""
    for tenant_id, chain_id, registry_address, source_id, expected_method in required_sources:
        matching = [
            authority
            for authority in authorities
            if authority.tenant_id == tenant_id
            and authority.source_id == source_id
            and (chain_id is None or authority.chain_id == chain_id)
            and (registry_address is None or authority.registry_address == registry_address)
        ]
        for authority in matching:
            if expected_method not in authority.methods:
                raise ValueError(
                    f"Configured {expected_method} source '{source_id}' authority must bind explicit signed method"
                )


class EventAuthorityError(ValueError):
    pass


class EventAuthority(Record):
    tenant_id: OpaqueId
    chain_id: UInt128
    registry_address: Address
    source_id: OpaqueId
    actors: tuple[OpaqueId, ...] = Field(min_length=1, max_length=16)
    dimensions: tuple[Dimension, ...] = Field(min_length=1, max_length=6)
    methods: tuple[IngestionMethod, ...] = Field(default=("internal",), min_length=1, max_length=4)
    valid_from: Epoch
    valid_until: Epoch

    @model_validator(mode="after")
    def coherent(self):
        if (
            self.valid_from >= self.valid_until
            or len(set(self.actors)) != len(self.actors)
            or len(set(self.dimensions)) != len(self.dimensions)
            or len(set(self.methods)) != len(self.methods)
            or ("internal" in self.methods and len(self.methods) > 1)
            or ("fireblocks" in self.methods and len(self.methods) > 1)
        ):
            raise ValueError("Invalid event authority")
        TransferScope(
            tenant_id=self.tenant_id,
            transfer_id="validation",
            chain_id=self.chain_id,
            registry_address=self.registry_address,
        )
        return self


class EventIngestionService:
    def __init__(self, db, cipher, principal: Principal, *, authorities: tuple[EventAuthority, ...], links=()):
        self.principal = Principal.model_validate(principal)
        self.links = ProviderLinkCatalog(links)
        if type(authorities) is not tuple or len(authorities) > 256:
            raise ValueError("Configure a bounded authority inventory")
        self.authorities = tuple(EventAuthority.model_validate(a) for a in authorities)
        methods_by_source: dict[tuple[str, str, str, str], set[str]] = {}
        for authority in self.authorities:
            key = (authority.tenant_id, authority.chain_id, authority.registry_address, authority.source_id)
            seen = methods_by_source.setdefault(key, set())
            seen.update(authority.methods)
            if "internal" in seen and len(seen) > 1:
                raise ValueError("Source authority cannot mix internal and provider-signed ingestion methods")
            if "fireblocks" in seen and len(seen) > 1:
                raise ValueError("Source authority cannot mix fireblocks with sequenced ingestion methods")
        self.store = PilotStore(db, cipher, self.principal)

    def require_authority(
        self,
        scope: TransferScope,
        *,
        source_id: str,
        dimension: Dimension,
        occurred_at: int,
        now: int,
        method: IngestionMethod,
    ) -> None:
        self.principal.require("events:ingest")
        self.principal.require("evidence:decrypt")
        if scope.tenant_id != self.principal.tenant_id or not any(
            authority.tenant_id == scope.tenant_id
            and authority.chain_id == scope.chain_id
            and authority.registry_address == scope.registry_address
            and authority.source_id == source_id
            and self.principal.actor_id in authority.actors
            and dimension in authority.dimensions
            and method in authority.methods
            and authority.valid_from <= occurred_at <= now < authority.valid_until
            for authority in self.authorities
        ):
            raise EventAuthorityError("Event source is outside the configured authority")

    async def ingest(self, source_event: SourceEvent, *, now: int) -> dict:
        return await self._ingest_with_evidence(source_event, now=now, evidence=(), method="internal")

    async def _ingest_with_evidence(
        self,
        source_event: SourceEvent,
        *,
        now: int,
        evidence: tuple[dict, ...],
        method: IngestionMethod = "internal",
    ) -> dict:
        event, evidence_ids = self._prepare_ingestion(source_event, now=now, evidence=evidence, method=method)
        async with self.store.transaction() as tx:
            return await self._ingest_transaction(
                tx, event, evidence=evidence, evidence_ids=evidence_ids, method=method
            )

    def _prepare_ingestion(
        self,
        source_event: SourceEvent,
        *,
        now: int,
        evidence: tuple[dict, ...],
        method: IngestionMethod = "internal",
    ):
        self.principal.require("events:ingest")
        self.principal.require("evidence:decrypt")
        if method not in _VALID_INGESTION_METHODS:
            raise ValueError("Unsupported event ingestion method")
        source = SourceEvent.model_validate(source_event)
        event = TransferEvent.model_validate({**source.model_dump(), "ingested_at": now})
        self.require_authority(
            event.scope,
            source_id=event.source_id,
            dimension=event.dimension,
            occurred_at=event.occurred_at,
            now=now,
            method=method,
        )
        if type(evidence) is not tuple or len(evidence) > 33:
            raise ValueError("Provider evidence exceeds retention bounds")
        if method != "internal" and not evidence:
            raise ValueError("Signed provider ingestion requires verified evidence")
        evidence_ids = [record_digest("clearproof/provider-evidence/v1", value) for value in evidence]
        return event, evidence_ids

    async def _ingest_transaction(self, tx, event, *, evidence, evidence_ids, method: IngestionMethod = "internal"):
        identity = record_digest(
            "clearproof/source-event-id/v1",
            {
                "tenant_id": self.principal.tenant_id,
                "source_id": event.source_id,
                "source_event_id": event.source_event_id,
            },
        )
        stream = record_digest(
            "clearproof/event-stream/v1",
            {
                "scope_digest": event.scope.digest,
                "source_id": event.source_id,
                "dimension": event.dimension,
            },
        )
        old = await tx.get("event", identity)
        if old is not None:
            previous = TransferEvent.model_validate_json(json.dumps(old["event"]))
            prior_provenance = await self._resolve_event_provenance(tx, old)
            content_matches = previous.content_digest == event.content_digest
            if not content_matches and prior_provenance == "custody" and method == "custody":
                # Pre-upgrade custody retries: legacy evidence_digest hashed the volatile
                # delivery timestamp; accept retry only when every other event field AND
                # the retained webhook evidence's (provider, raw_sha256) match verbatim.
                content_matches = await self._matches_legacy_custody_retry(tx, previous, old, event, evidence)
            elif (
                not content_matches
                and prior_provenance == "fireblocks"
                and method == "fireblocks"
                and previous.source_sequence >= 10**15
                and previous.source_sequence // 2048 == event.source_sequence
            ):
                # Compatibility for historical scaled Fireblocks sequences (created_ms * 2048 + ...).
                content_matches = (
                    previous.model_copy(update={"source_sequence": event.source_sequence}).content_digest
                    == event.content_digest
                )
            if (
                not content_matches
                or bool(old.get("evidence_records", [])) != bool(evidence_ids)
                or prior_provenance != method
            ):
                raise RecordConflict("Source event identity belongs to different content")
            return {"event_id": identity, "ingested_at": previous.ingested_at, "duplicate": True}
        ids = await tx.event_ids(event.scope.digest)
        if len(ids) >= 256:
            raise ValueError("Transfer event capacity exceeded")
        for evidence_id, value in zip(evidence_ids, evidence, strict=True):
            existing = await tx.get("provider-evidence", evidence_id)
            if existing is None:
                await tx.put("provider-evidence", evidence_id, value)
            elif existing != value:
                raise RecordConflict("Provider evidence identity differs")
        # Persist reviewer identity and adapter-assigned provenance inside ciphertext, not the public index.
        await tx.put(
            "event",
            identity,
            {
                "actor_id": self.principal.actor_id,
                "provenance": method,
                "event": event.model_dump(mode="json"),
                "evidence_records": evidence_ids,
            },
        )
        if method == "fireblocks":
            await tx.index_event(
                identity,
                event.scope.digest,
                stream,
                event.source_sequence,
                allow_equal_sequence=True,
            )
        else:
            await tx.index_event(identity, event.scope.digest, stream, event.source_sequence)
        await tx.append_worm_audit(
            event_type="transfer_event_ingested",
            transfer_ref=event.scope.transfer_id,
            occurred_at=event.ingested_at,
            metadata={
                "event_id": identity,
                "source_id": event.source_id,
                "dimension": event.dimension,
                "state": event.state,
                "provenance": method,
            },
        )
        return {"event_id": identity, "ingested_at": event.ingested_at, "duplicate": False}

    async def _matches_legacy_custody_retry(
        self,
        tx,
        previous: TransferEvent,
        old_record: dict,
        incoming: TransferEvent,
        incoming_evidence: tuple[dict, ...],
    ) -> bool:
        if (
            previous.model_copy(update={"evidence_digest": incoming.evidence_digest}).content_digest
            != incoming.content_digest
        ):
            return False
        new_ev = next(
            (ev for ev in incoming_evidence if ev.get("schema_version") == "clearproof-custody-webhook-evidence-v1"),
            None,
        )
        if new_ev is None:
            return False
        for ref in old_record.get("evidence_records") or ():
            stored_ev = await tx.get("provider-evidence", ref)
            if (
                isinstance(stored_ev, dict)
                and stored_ev.get("schema_version") == "clearproof-custody-webhook-evidence-v1"
                and stored_ev.get("provider") == new_ev.get("provider")
                and stored_ev.get("raw_sha256") == new_ev.get("raw_sha256")
            ):
                return True
        return False

    async def investigate(self, scope: TransferScope, *, now: int):
        self.principal.require("evidence:read")
        self.principal.require("evidence:decrypt")
        scope = TransferScope.model_validate(scope)
        if scope.tenant_id != self.principal.tenant_id:
            raise EventAuthorityError("Investigation is outside the authenticated tenant")
        async with self.store.transaction() as tx:
            events, _, unsequenced = await self._load_events_detailed(tx, scope.digest)
        report = reconcile(scope, events, now=now, allow_equal_sequence_sources=unsequenced)
        return report.model_copy(
            update={"provider_links": self.links.for_events(self.principal.tenant_id, scope.digest, events)}
        )

    async def _resolve_event_provenance(self, tx, value: dict) -> str:
        if "provenance" in value:
            return value["provenance"]
        evidence_records = value.get("evidence_records") or ()
        for evidence_id in reversed(evidence_records):
            evidence = await tx.get("provider-evidence", evidence_id)
            if isinstance(evidence, dict):
                inferred = _LEGACY_EVIDENCE_SCHEMA_PROVENANCE.get(str(evidence.get("schema_version", "")))
                if inferred is not None:
                    return inferred
        return "internal"

    async def _load_events_detailed(
        self, tx, scope_digest: str
    ) -> tuple[tuple[TransferEvent, ...], int, frozenset[str]]:
        events = []
        quarantined = 0
        unsequenced: set[str] = set()
        sequenced: set[str] = set()
        for record_id in await tx.event_ids(scope_digest):
            value = await tx.get("event", record_id)
            if value is None:
                raise ValueError("Indexed event is missing")
            event = TransferEvent.model_validate_json(json.dumps(value["event"]))
            expected = record_digest(
                "clearproof/source-event-id/v1",
                {
                    "tenant_id": self.principal.tenant_id,
                    "source_id": event.source_id,
                    "source_event_id": event.source_event_id,
                },
            )
            if (
                expected != record_id
                or event.scope.digest != scope_digest
                or event.scope.tenant_id != self.principal.tenant_id
            ):
                raise ValueError("Indexed event identity or scope differs")
            has_explicit_provenance = "provenance" in value
            provenance = await self._resolve_event_provenance(tx, value)
            if provenance not in _VALID_INGESTION_METHODS:
                raise ValueError("Retained event provenance is invalid")
            if provenance != "internal" and not value.get("evidence_records"):
                raise ValueError("Signed provider event is missing retained evidence")
            matching_authorities = [
                authority
                for authority in self.authorities
                if authority.tenant_id == event.scope.tenant_id
                and authority.chain_id == event.scope.chain_id
                and authority.registry_address == event.scope.registry_address
                and authority.source_id == event.source_id
            ]
            if matching_authorities and not any(provenance in authority.methods for authority in matching_authorities):
                if not has_explicit_provenance:
                    # Quarantine unverifiable legacy rows without admitting them as verified facts or
                    # breaking investigation/queue pages for verified events in the same scope.
                    quarantined += 1
                    continue
                raise ValueError("Retained event provenance does not match configured source authority")
            if provenance == "fireblocks":
                unsequenced.add(event.source_id)
            else:
                sequenced.add(event.source_id)
            events.append(event)
        if unsequenced & sequenced:
            raise ValueError("Source cannot mix sequenced and unsequenced event provenance")
        return tuple(events), quarantined, frozenset(unsequenced)

    async def queue(self, request: QueueRequest, *, now: int) -> QueuePage:
        self.principal.require("evidence:read")
        self.principal.require("evidence:decrypt")
        request = QueueRequest.model_validate(request)
        items = []
        async with self.store.transaction() as tx:
            scopes = await tx.event_scopes(after=request.after, limit=request.limit)
            for digest in scopes[: request.limit]:
                events, quarantined, unsequenced = await self._load_events_detailed(tx, digest)
                if not events:
                    if quarantined > 0:
                        continue
                    raise ValueError("Indexed transfer has no events")
                report = reconcile(events[0].scope, events, now=now, allow_equal_sequence_sources=unsequenced)
                findings = tuple(f for f in report.findings if f.age_seconds >= request.minimum_age_seconds)
                if findings:
                    items.append(
                        QueueItem(
                            scope=events[0].scope,
                            scope_digest=digest,
                            states=report.states,
                            findings=findings,
                            oldest_age_seconds=max(f.age_seconds for f in findings),
                            provider_links=self.links.for_events(self.principal.tenant_id, digest, events),
                        )
                    )
        return QueuePage(
            as_of=now,
            scanned_transfers=min(len(scopes), request.limit),
            items=tuple(sorted(items, key=lambda item: (-item.oldest_age_seconds, item.scope_digest))),
            next_cursor=scopes[request.limit - 1] if len(scopes) > request.limit else None,
        )
