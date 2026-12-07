"""One leased job per worker; PostgreSQL bounds concurrency across workers.

The API never starts a prover task. Run workers as separately supervised Linux
processes with independently provisioned operator configuration. Lease failures
cancel and reap the owned runtime before releasing or abandoning its slot.
"""

import asyncio
import signal
import time
from contextlib import suppress

from fastapi import HTTPException

from src.prover.pilot_prover import PilotProvingError
from src.prover.pilot_verifier import PairingCapacityExceeded
from src.services.proof_jobs import ProofJobService
from src.storage.key_provider import KeyProviderUnavailableError
from src.storage.proof_jobs import LeaseLost, ProofJobError


class ProofJobWorker:
    def __init__(self, service: ProofJobService):
        self.service = service
        self.queue = service.queue
        self._claim_cursor: tuple[int, int, str] | None = None

    async def _watch(self, claim):
        while True:
            async with asyncio.timeout(5):
                state = await self.queue.heartbeat(claim)
            if state != "proving":
                return state
            await asyncio.sleep(2)

    async def _execute(self, claim):
        async with asyncio.timeout(max(1, claim.snapshot.expires_at - int(time.time()))):
            return await self.service.execute(claim)

    async def run_once(self) -> bool:
        """True means one claim was handled; false means no runnable slot/job."""
        can_claim = getattr(self.service, "can_claim", None)
        next_cursor: list[tuple[int, int, str]] = []
        try:
            async with asyncio.timeout(5):
                if can_claim is not None:
                    claim = await self.queue.claim(
                        can_claim=can_claim,
                        after_cursor=self._claim_cursor,
                        cursor_out=next_cursor,
                    )
                else:
                    claim = await self.queue.claim()
        except TimeoutError:
            if next_cursor:
                self._claim_cursor = next_cursor[0]
            raise
        self._claim_cursor = next_cursor[0] if next_cursor else None
        if claim is None:
            return False
        work = asyncio.create_task(self._execute(claim))
        watch = asyncio.create_task(self._watch(claim))
        error, retryable = "worker_interrupted", True
        cancelled = False
        completed = False
        try:
            done, _ = await asyncio.wait((work, watch), return_when=asyncio.FIRST_COMPLETED)
            if watch in done:
                state = watch.result()
                error, retryable = ("job_expired", False) if state == "job_expired" else ("worker_interrupted", False)
            else:
                work.result()
                completed = True
        except PairingCapacityExceeded:
            # Existing transient interruption state preserves bounded queue
            # retries; local saturation is not invalid customer evidence.
            error = "worker_interrupted"
        except PilotProvingError:
            error = "prover_failed"
        except ProofJobError as exc:
            error = "configuration_changed" if str(exc) == "configuration_changed" else "current_state_rejected"
            retryable = False
        except (ValueError, TypeError, KeyError, HTTPException):
            error, retryable = "current_state_rejected", False
        except TimeoutError:
            # A heartbeat timeout is an interruption, not evidence of business
            # expiry. Database expiry wins in the fenced completion transaction.
            pass
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            # Worker/database/runtime exception text must not expose inputs.
            pass
        finally:
            # Cancel each task once; repeated cancellation must not interrupt a
            # backend's subprocess reaping. Shield the owned cleanup task.
            for task in (work, watch):
                if not task.done():
                    task.cancel()
            cleanup = asyncio.ensure_future(asyncio.gather(work, watch, return_exceptions=True))
            while not cleanup.done():
                try:
                    await asyncio.shield(cleanup)
                except asyncio.CancelledError:
                    cancelled = True
            if not completed:
                # The child is gone before this acknowledgement. If storage is
                # unavailable/lost, abandon the fenced lease for crash recovery.
                with suppress(Exception):
                    async with asyncio.timeout(5):
                        await self.queue.finish(claim, error=error, retryable=retryable)
        if cancelled:
            raise asyncio.CancelledError
        return True

    async def run(self, stop: asyncio.Event):
        """Supervised poll loop; stop is also checked between completed claims."""
        kms_backoff = 1.0
        while not stop.is_set():
            wait_seconds = 1.0
            try:
                handled = await self.run_once()
                kms_backoff = 1.0
            except KeyProviderUnavailableError:
                handled = False
                wait_seconds = kms_backoff
                kms_backoff = min(kms_backoff * 2.0, 30.0)
            except (TimeoutError, LeaseLost):
                handled = False
            if not handled:
                with suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), timeout=wait_seconds)


async def serve():
    """Operator command: python -m src.prover.proof_job_worker.

    Configure DATABASE_URL, the same PII keyring/KMS provider, and proving targets or
    declarative runtimes (`PILOT_RUNTIME_CONFIG` / `PILOT_RUNTIME_FACTORY`) used by the
    API. Signals cancel the active job and wait for its runtime cleanup.
    SQL stores queue limits; replicas cannot independently multiply them.
    """
    from src.api.runtime_bootstrap import load_declarative_runtimes
    from src.api.target_configuration import load_operator_runtimes
    from src.services.proving_configuration import load_proving_targets
    from src.storage.database import Database
    from src.storage.key_provider import load_key_provider_from_env
    from src.storage.keyring import load_keyring
    from src.storage.pilot_cipher import RecordCipher

    keyring = load_keyring()
    key_provider = load_key_provider_from_env(keyring)
    cipher = RecordCipher(keyring, key_provider=key_provider)
    declarative_runtimes = load_declarative_runtimes()
    db = Database(pool_min=1, pool_max=4)
    await db.connect()
    try:
        targets = await load_proving_targets(db, cipher)
        factory_runtimes = await load_operator_runtimes(db, cipher)
        runtimes = dict(declarative_runtimes)
        for tenant_id, runtime in factory_runtimes.items():
            if tenant_id in runtimes:
                raise RuntimeError("Duplicate runtime configured in both PILOT_RUNTIME_CONFIG and factory")
            runtimes[tenant_id] = runtime
        provable_runtimes = {
            tenant_id: runtime
            for tenant_id, runtime in runtimes.items()
            if runtime.prover is not None and runtime.sanctions is not None
        }
        if not targets and not provable_runtimes:
            raise RuntimeError("Configure operator proving targets or provable runtimes before starting a worker")
        stop = asyncio.Event()
        task = asyncio.create_task(
            ProofJobWorker(ProofJobService(db, cipher, targets, runtimes=provable_runtimes or None)).run(stop)
        )
        loop = asyncio.get_running_loop()

        def shutdown():
            stop.set()
            task.cancel()

        installed = []
        try:
            for signum in (signal.SIGTERM, signal.SIGINT):
                loop.add_signal_handler(signum, shutdown)
                installed.append(signum)
            with suppress(asyncio.CancelledError):
                await task
        finally:
            if not task.done():
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
            for signum in installed:
                loop.remove_signal_handler(signum)
    finally:
        await db.close()


def main():
    import sys

    try:
        asyncio.run(serve())
    except Exception:
        # No unredacted provider/database/factory traceback in supervisor logs.
        print("Pilot proof worker stopped: check operator configuration and service availability", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
