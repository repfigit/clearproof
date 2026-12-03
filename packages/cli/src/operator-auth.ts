import fs from 'node:fs';
import path from 'node:path';
import type { PilotClientContext } from '@clearproof/proof';

export interface OperatorApiOptions {
  apiUrl?: string;
  tokenEnv?: string;
}

export function resolveOperatorContext(opts: OperatorApiOptions): PilotClientContext {
  const base = (opts.apiUrl ?? process.env.CLEARPROOF_API_URL ?? '').trim();
  const envName = (opts.tokenEnv ?? 'CLEARPROOF_API_TOKEN').trim();
  const token = (process.env[envName] ?? '').trim();
  if (!base) {
    throw new Error('API origin is required (--api-url or CLEARPROOF_API_URL)');
  }
  if (!token) {
    throw new Error(`Authentication token is required in environment variable ${envName}`);
  }
  return { base, token };
}

export function readJsonValue(filePath: string): unknown {
  const raw = fs.readFileSync(path.resolve(filePath), 'utf8');
  return JSON.parse(raw);
}

export function readJsonObject(filePath: string): Record<string, unknown> {
  const parsed = readJsonValue(filePath);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Expected a JSON object');
  }
  return parsed as Record<string, unknown>;
}

export function printJson(value: unknown): void {
  console.log(JSON.stringify(value, null, 2));
}
