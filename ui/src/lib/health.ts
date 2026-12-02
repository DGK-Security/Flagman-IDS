// Small decisions about the sensor's health, kept out of the components so
// they can be tested.

import type { MessageKey } from './i18n/en';
import type { Health, SuricataHealth, SuricataProblem } from './types';

/** A saturation that happened less than this long ago is shown as a warning. */
export const RECENT_SATURATION_MS = 10 * 60_000;

export interface Saturation {
  level: 'warning' | 'neutral';
  /** When the sensor was last full (milliseconds since 1970). */
  at: number;
}

/**
 * Whether the detector was saturated during this run, and how recently.
 * In replay mode "now" is the last packet of the capture, not the clock.
 */
export function saturation(health: Health): Saturation | null {
  if (health.saturated_at === null) return null;
  const now = health.clock === 'live' ? health.server_time : (health.last_packet_at ?? health.server_time);
  const recent = now - health.saturated_at < RECENT_SATURATION_MS;
  return { level: recent ? 'warning' : 'neutral', at: health.saturated_at };
}

export interface SuricataStatus {
  level: 'good' | 'warning' | 'neutral';
  /** The message to show; `health.suricata.reading` takes a {hits} count. */
  key: MessageKey;
  /** Tooltip: the log's path while reading, the full error otherwise. */
  title: string;
  count?: number;
}

const PROBLEM_KEYS: Record<SuricataProblem, MessageKey> = {
  missing: 'health.suricata.missing',
  permission_denied: 'health.suricata.denied',
  other: 'health.suricata.error',
};

/** What the health strip says about Suricata. */
export function suricataStatus(suricata: SuricataHealth | undefined): SuricataStatus {
  if (!suricata || !suricata.enabled) return { level: 'neutral', key: 'health.suricata.off', title: '' };
  if (suricata.events_unprocessed > 0) {
    return { level: 'warning', key: 'health.suricata.unprocessed', title: suricata.eve_path ?? '', count: suricata.events_unprocessed };
  }
  if (suricata.reading) return { level: 'good', key: 'health.suricata.reading', title: suricata.eve_path ?? '' };
  // A sensor from before the problem field existed sends none: say "not found".
  const key = PROBLEM_KEYS[suricata.problem ?? 'missing'];
  return { level: 'warning', key, title: suricata.last_error ?? '' };
}

export interface StorageItem {
  level: 'good' | 'warning' | 'critical';
  key: MessageKey;
  /** Fills the message's {count}, when it has one. */
  count?: number;
  /** Tooltip: the last storage error, if any. */
  title: string;
}

/**
 * What the health strip says about storage. Each loss is shown on its own,
 * so "saving results" is never shown alone when something was lost. Replay
 * writes directly and stops at the first error, so it shows nothing here.
 */
export function storageStatus(health: Health): StorageItem[] {
  const storage = health.storage;
  if (health.mode === 'replay' || !storage) return [];
  const title = storage.last_error ?? '';
  const items: StorageItem[] = [];
  if (storage.state === 'failed') items.push({ level: 'critical', key: 'health.storage.failed', title });
  else if (storage.state === 'retrying')
    items.push({ level: 'warning', key: 'health.storage.retrying', count: storage.retries, title });
  else items.push({ level: 'good', key: 'health.storage.ok', title: '' });
  if (storage.results_not_saved > 0)
    items.push({ level: 'critical', key: 'health.storage.not_saved', count: storage.results_not_saved, title });
  if (storage.results_uncertain > 0)
    items.push({ level: 'critical', key: 'health.storage.uncertain', count: storage.results_uncertain, title });
  if (storage.flows_trimmed > 0)
    items.push({ level: 'warning', key: 'health.storage.trimmed', count: storage.flows_trimmed, title: '' });
  if (storage.prune_failures > 0)
    items.push({ level: 'warning', key: 'health.storage.prune', count: storage.prune_failures, title });
  return items;
}
