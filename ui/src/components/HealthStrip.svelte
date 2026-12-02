<!-- One line on the sensor's state: is it capturing, losing packets, full, reading Suricata? -->
<script lang="ts">
  import { formatNumber, formatTime } from '../lib/format';
  import { saturation, storageStatus, suricataStatus } from '../lib/health';
  import { fmt, t } from '../lib/i18n/index.svelte';
  import type { Health } from '../lib/types';
  import StatusIcon from './StatusIcon.svelte';

  let { health, error }: { health: Health | null; error: string | null } = $props();

  const capture = $derived.by(() => {
    if (error || !health) return { level: 'critical' as const, text: t('health.unreachable') };
    if (health.mode === 'replay') return { level: 'neutral' as const, text: t('health.replay', { source: health.source }) };
    if (!health.running) return { level: 'critical' as const, text: t('health.stopped') };
    return { level: 'good' as const, text: t('health.live', { source: health.source }) };
  });

  const saturated = $derived(health ? saturation(health) : null);
  const storage = $derived(health ? storageStatus(health) : []);

  const suricata = $derived.by(() => {
    const status = suricataStatus(health?.suricata);
    const hits = formatNumber(health?.suricata.hits ?? 0, fmt());
    return { level: status.level, text: t(status.key, { hits, count: formatNumber(status.count ?? 0, fmt()) }), title: status.title };
  });
</script>

<section class="strip" aria-label={t('health.title')}>
  <span class="item strong"><StatusIcon level={capture.level} /> <span class="ltr-safe">{capture.text}</span></span>
  {#if health && !error}
    <span class="item">
      <span class="muted">{t('health.packets')}</span>
      <span class="num">{formatNumber(health.packets, fmt())}</span>
    </span>
    {#if health.kernel_dropped !== null}
      {#if health.kernel_dropped > 0}
        <span class="item">
          <StatusIcon level="warning" />
          <span class="muted">{t('health.drops')}</span>
          <span class="num">{formatNumber(health.kernel_dropped, fmt())}</span>
        </span>
      {:else}
        <span class="item"><StatusIcon level="good" /> {t('health.no_drops')}</span>
      {/if}
    {/if}
    {#if saturated}
      <span
        class="item"
        title={t('health.saturated.help', {
          entries: formatNumber(health.detector_evicted, fmt()),
          flows: formatNumber(health.flows_evicted, fmt()),
        })}
      >
        <StatusIcon level={saturated.level} />
        {t('health.saturated')}
        <span class="muted">{t('health.saturated.last', { time: formatTime(saturated.at, fmt()) })}</span>
      </span>
    {/if}
    <span class="item">
      <span class="muted">{t('health.last_packet')}</span>
      <span class="num">
        {health.last_packet_at ? formatTime(health.last_packet_at, fmt()) : t('health.none_yet')}
      </span>
    </span>
    <span class="item" title={suricata.title}>
      <StatusIcon level={suricata.level} />
      <span class="muted">{t('health.suricata')}</span>
      {suricata.text}
    </span>
    {#each storage as item, index (item.key)}
      <span class="item" title={item.title}>
        <StatusIcon level={item.level} />
        {#if index === 0}<span class="muted">{t('health.storage')}</span>{/if}
        {t(item.key, { count: formatNumber(item.count ?? 0, fmt()) })}
      </span>
    {/each}
    {#if health.detector_late_events > 0}
      <span class="item" title={t('health.late.help')}>
        <span class="muted">{t('health.late')}</span>
        <span class="num">{formatNumber(health.detector_late_events, fmt())}</span>
      </span>
    {/if}
  {/if}
</section>

<style>
  .strip {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 20px;
    align-items: center;
    padding: 10px 14px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    font-size: 0.9rem;
  }
  .item {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .strong {
    font-weight: 600;
  }
  .ltr-safe {
    unicode-bidi: plaintext;
  }
</style>
