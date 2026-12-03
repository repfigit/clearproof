import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { load } from 'js-yaml';
import { CONTENT_DIR } from './parser.js';

export interface Signal {
  index: number;
  name: string;
  type: string;
  description: string;
  source: string;
  onChainUsage: string;
  isOutput: boolean;
}

interface SignalsFile {
  signals?: Signal[];
  pilot_signals?: Signal[];
}

function loadSignalsFile(): SignalsFile {
  const filePath = resolve(CONTENT_DIR, 'signals.yaml');
  const raw = readFileSync(filePath, 'utf-8');
  return load(raw) as SignalsFile;
}

/**
 * List all 16 historical legacy public circuit signals.
 */
export function listSignals(): Signal[] {
  return loadSignalsFile().signals ?? [];
}

/**
 * Get a single legacy signal by name.
 */
export function getSignal(name: string): Signal | null {
  return listSignals().find((s) => s.name === name) ?? null;
}

/**
 * List all 8 current `pilot-transfer-v3` public circuit signals.
 */
export function listPilotSignals(): Signal[] {
  return loadSignalsFile().pilot_signals ?? [];
}

/**
 * Get a single `pilot-transfer-v3` signal by name.
 */
export function getPilotSignal(name: string): Signal | null {
  return listPilotSignals().find((s) => s.name === name) ?? null;
}
