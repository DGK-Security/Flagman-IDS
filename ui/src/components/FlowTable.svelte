<!-- A table of connections, one row each. Used by the traffic page and the incident page. -->
<script lang="ts">
  import { formatBytes, formatNumber, formatTime } from '../lib/format';
  import { fmt, t } from '../lib/i18n/index.svelte';
  import { portLabel } from '../lib/services';
  import type { FlowRow } from '../lib/types';
  import IpAddress from './IpAddress.svelte';

  let { flows }: { flows: FlowRow[] } = $props();
</script>

<div class="table-wrap">
  <table>
    <thead>
      <tr>
        <th>{t('col.time')}</th>
        <th>{t('col.protocol')}</th>
        <th>{t('col.from')}</th>
        <th>{t('col.to')}</th>
        <th class="num">{t('col.packets')}</th>
        <th class="num">{t('col.bytes')}</th>
        <th>{t('col.outcome')}</th>
      </tr>
    </thead>
    <tbody>
      {#each flows as flow (flow.id)}
        <tr>
          <td class="time">{formatTime(flow.first_seen, fmt())}</td>
          <td>{flow.protocol.toUpperCase()}</td>
          <td class="nowrap"><IpAddress ip={flow.src_ip} /> <span class="mono muted ltr">:{flow.src_port}</span></td>
          <td class="nowrap"><IpAddress ip={flow.dst_ip} /> <span class="mono muted ltr">{portLabel(flow.dst_port)}</span></td>
          <td class="num">{formatNumber(flow.packets_fwd + flow.packets_rev, fmt())}</td>
          <td class="num">{formatBytes(flow.bytes_fwd + flow.bytes_rev, fmt())}</td>
          <td>{flow.tcp_outcome ? t(`outcome.${flow.tcp_outcome}`) : ''}</td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  .nowrap {
    white-space: nowrap;
  }
</style>
