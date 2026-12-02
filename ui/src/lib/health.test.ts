import { describe, expect, it } from 'vitest';
import { RECENT_SATURATION_MS, saturation, storageStatus, suricataStatus } from './health';
import type { Health, SuricataHealth } from './types';

function health(overrides: Partial<Health>): Health {
  return {
    version: '0.1.0',
    mode: 'live',
    source: 'eth0',
    started_at: 0,
    last_packet_at: null,
    packets: 0,
    bytes: 0,
    packets_skipped: 0,
    kernel_received: null,
    kernel_dropped: null,
    flows_active: 0,
    flows_evicted: 0,
    detector_evicted: 0,
    detector_late_events: 0,
    saturated_at: null,
    suricata: { enabled: false, eve_path: null, reading: false, hits: 0, events_unprocessed: 0, records_skipped: 0, problem: null, last_error: null },
    storage: {
      state: 'ok',
      batches_saved: 0,
      results_saved: 0,
      retries: 0,
      results_not_saved: 0,
      results_uncertain: 0,
      flows_trimmed: 0,
      prune_failures: 0,
      last_error: null,
    },
    running: true,
    server_time: 100 * 60_000,
    clock: 'live',
    ...overrides,
  };
}

describe('saturation', () => {
  it('is absent while the sensor was never full', () => {
    expect(saturation(health({}))).toBeNull();
  });

  it('is a warning while recent, then a quiet note', () => {
    const now = 100 * 60_000;
    expect(saturation(health({ saturated_at: now - 60_000 }))).toEqual({ level: 'warning', at: now - 60_000 });
    const old = now - RECENT_SATURATION_MS - 1;
    expect(saturation(health({ saturated_at: old }))?.level).toBe('neutral');
  });

  it('measures time from the last packet in replay mode', () => {
    const replay = health({ clock: 'latest_data', mode: 'replay', last_packet_at: 5_000, saturated_at: 4_000 });
    expect(saturation(replay)?.level).toBe('warning');
  });
});

describe('suricataStatus', () => {
  const eve = '/var/log/suricata/eve.json';
  const suricata = (overrides: Partial<SuricataHealth>): SuricataHealth => ({
    enabled: true,
    eve_path: eve,
    reading: false,
    hits: 0,
    events_unprocessed: 0,
    records_skipped: 0,
    problem: null,
    last_error: null,
    ...overrides,
  });

  it('says "not used" when Suricata is turned off', () => {
    expect(suricataStatus(suricata({ enabled: false })).key).toBe('health.suricata.off');
  });

  it('says "reading" with the log path as tooltip', () => {
    expect(suricataStatus(suricata({ reading: true, hits: 3 }))).toEqual({
      level: 'good',
      key: 'health.suricata.reading',
      title: eve,
    });
  });

  it('names the problem, so a permission error is not shown as "not found"', () => {
    const denied = suricataStatus(suricata({ problem: 'permission_denied', last_error: 'may not read' }));
    expect(denied).toEqual({ level: 'warning', key: 'health.suricata.denied', title: 'may not read' });
    expect(suricataStatus(suricata({ problem: 'missing' })).key).toBe('health.suricata.missing');
    expect(suricataStatus(suricata({ problem: 'other' })).key).toBe('health.suricata.error');
  });

  it('falls back to "not found" for a sensor that sends no problem', () => {
    expect(suricataStatus(suricata({ problem: null })).key).toBe('health.suricata.missing');
  });

  it('reports valid events not processed during shutdown', () => {
    expect(suricataStatus(suricata({ reading: true, events_unprocessed: 7 }))).toEqual({
      level: 'warning', key: 'health.suricata.unprocessed', title: eve, count: 7,
    });
  });
});

describe('storageStatus', () => {
  const storage = (overrides: Partial<Health['storage']>): Health =>
    health({ storage: { ...health({}).storage, ...overrides } });
  const keys = (h: Health) => storageStatus(h).map((item) => item.key);

  it('says it is saving while nothing was lost', () => {
    expect(storageStatus(storage({}))).toEqual([{ level: 'good', key: 'health.storage.ok', title: '' }]);
  });

  it('shows retries as a warning, with the error as tooltip', () => {
    const [item] = storageStatus(storage({ state: 'retrying', retries: 3, last_error: 'database is locked' }));
    expect(item).toEqual({ level: 'warning', key: 'health.storage.retrying', count: 3, title: 'database is locked' });
  });

  it('never says "saving" next to a loss, and keeps lost and uncertain apart', () => {
    const failed = storage({ state: 'failed', results_not_saved: 40, results_uncertain: 7, last_error: 'disk full' });
    expect(keys(failed)).toEqual(['health.storage.failed', 'health.storage.not_saved', 'health.storage.uncertain']);
    expect(storageStatus(failed).every((item) => item.level === 'critical')).toBe(true);
    expect(storageStatus(failed)[1]?.count).toBe(40);
    expect(storageStatus(failed)[2]?.count).toBe(7);
  });

  it('shows results refused after an otherwise healthy run', () => {
    expect(keys(storage({ results_not_saved: 2 }))).toEqual(['health.storage.ok', 'health.storage.not_saved']);
  });

  it('reports failed deletions of old data as a warning only', () => {
    const items = storageStatus(storage({ prune_failures: 1 }));
    expect(items.map((item) => item.level)).toEqual(['good', 'warning']);
  });

  it('warns, without alarm, when a flood made it delete old connections early', () => {
    const items = storageStatus(storage({ flows_trimmed: 1_500 }));
    expect(items.map((item) => [item.level, item.key, item.count])).toEqual([
      ['good', 'health.storage.ok', undefined],
      ['warning', 'health.storage.trimmed', 1_500],
    ]);
  });

  it('shows nothing in replay mode', () => {
    expect(storageStatus(health({ mode: 'replay', clock: 'latest_data' }))).toEqual([]);
  });
});
