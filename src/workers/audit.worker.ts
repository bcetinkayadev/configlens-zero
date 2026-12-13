/// <reference lib="webworker" />
import { parseConfig } from '../parsers';
import { runAudit, compareAudits } from '../engine';
import type { EnvironmentProfile, Vendor } from '../core/schema';

interface AuditMessage { type: 'audit'; id: string; raw: string; vendor?: Vendor; filename?: string; profile: EnvironmentProfile }
interface DriftMessage { type: 'drift'; id: string; before: string; after: string; vendor?: Vendor; profile: EnvironmentProfile }
interface BatchMessage { type: 'batch'; id: string; files: Array<{ name: string; raw: string }>; vendor?: Vendor; profile: EnvironmentProfile }
type Incoming = AuditMessage | DriftMessage | BatchMessage;
const workerScope = self as unknown as DedicatedWorkerGlobalScope;

workerScope.onmessage = (event: MessageEvent<Incoming>) => {
  const message = event.data;
  try {
    if (message.type === 'audit') {
      const parsed = parseConfig(message.raw, message.vendor, message.filename);
      const result = runAudit(parsed.config, message.profile);
      workerScope.postMessage({ id: message.id, type: 'audit-result', result, detected: parsed.detected });
      return;
    }
    if (message.type === 'drift') {
      const beforeParsed = parseConfig(message.before, message.vendor);
      const afterParsed = parseConfig(message.after, message.vendor);
      const before = runAudit(beforeParsed.config, message.profile);
      const after = runAudit(afterParsed.config, message.profile);
      workerScope.postMessage({ id: message.id, type: 'drift-result', before, after, drift: compareAudits(before, after) });
      return;
    }

    const results = message.files.map(file => {
      const parsed = parseConfig(file.raw, message.vendor, file.name);
      return { name: file.name, result: runAudit(parsed.config, message.profile), detected: parsed.detected };
    });
    workerScope.postMessage({ id: message.id, type: 'batch-result', results });
  } catch (error) {
    workerScope.postMessage({ id: message.id, type: 'error', error: error instanceof Error ? error.message : String(error) });
  }
};
