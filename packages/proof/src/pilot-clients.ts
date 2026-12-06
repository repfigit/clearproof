/** Typed client wrappers for Clearproof v0.9/v1.0 authenticated pilot API endpoints. */
import { requestPilotApi } from './api-client.js';

export interface PilotClientContext {
  base: string;
  token: string;
  signal?: AbortSignal;
}

export function upsertTrustProfile(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/profiles', method: 'POST', body: payload });
}

export function readTrustProfile(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/profiles/read', method: 'POST', body: payload });
}

export function createTransferSession(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/sessions', method: 'POST', body: payload });
}

export function readTransferSession(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/sessions/read', method: 'POST', body: payload });
}

export function submitProofJob(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/proof/jobs', method: 'POST', body: payload });
}

export function listProofJobs(ctx: PilotClientContext): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/proof/jobs', method: 'GET' });
}

export function getProofJob(ctx: PilotClientContext, jobId: string): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/proof/jobs/{job_id}', method: 'GET', params: { job_id: jobId } });
}

export function cancelProofJob(ctx: PilotClientContext, jobId: string): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/proof/jobs/{job_id}/cancel', method: 'POST', params: { job_id: jobId }, body: {} });
}

export function retryProofJob(ctx: PilotClientContext, jobId: string): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/proof/jobs/{job_id}/retry', method: 'POST', params: { job_id: jobId }, body: {} });
}

export function sendBilateralEvidence(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/bilateral/send', method: 'POST', body: payload });
}

export function probeBilateralPeer(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/bilateral/probe', method: 'POST', body: payload });
}

export function appendAuditEntry(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/audit/append', method: 'POST', body: payload });
}

export function verifyAuditChain(ctx: PilotClientContext, payload: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/audit/verify', method: 'POST', body: payload });
}

export function exportSupervisorPack(ctx: PilotClientContext, payload: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/audit/export', method: 'POST', body: payload });
}

export function exportEvidenceBundle(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/evidence/export', method: 'POST', body: payload });
}

export function activatePolicy(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/policy/activate', method: 'POST', body: payload });
}

export function publishQuorumRoots(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/roots/quorum-publish', method: 'POST', body: payload });
}

export function clearQuorumRootHalt(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/roots/quorum-clear-halt', method: 'POST', body: payload });
}

export function getQuorumRootStatus(ctx: PilotClientContext): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/roots/quorum-status', method: 'GET' });
}

export function rescreenSanctionsDelta(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/sanctions/rescreen', method: 'POST', body: payload });
}

export function createTenantApiKey(ctx: PilotClientContext, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/admin/api-keys', method: 'POST', body: payload });
}

export function listTenantApiKeys(ctx: PilotClientContext): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/admin/api-keys', method: 'GET' });
}

export function revokeTenantApiKey(ctx: PilotClientContext, keyId: string): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/admin/api-keys/{key_id}/revoke', method: 'POST', params: { key_id: keyId }, body: {} });
}

export function rotateTenantApiKey(
  ctx: PilotClientContext,
  keyId: string,
  payload: Record<string, unknown> = {},
): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/admin/api-keys/{key_id}/rotate', method: 'POST', params: { key_id: keyId }, body: payload });
}

export function getPilotUsage(ctx: PilotClientContext): Promise<Record<string, unknown>> {
  return requestPilotApi({ ...ctx, path: '/pilot/usage', method: 'GET' });
}

export function getPilotReadiness(
  ctx: PilotClientContext,
  capability: string,
  targetId: string,
): Promise<Record<string, unknown>> {
  return requestPilotApi({
    ...ctx,
    path: '/pilot/readiness/{capability}/{target_id}',
    method: 'GET',
    params: { capability, target_id: targetId },
  });
}
