<!-- The Flagman flag, drawn inline so the pole can follow the dashboard theme. -->
<script lang="ts">
  let { size = 28 }: { size?: number } = $props();

  // The view box is cropped to the drawing, which is 273 wide and 366 tall.
  const width = $derived(Math.round((size * 273) / 366));
</script>

<svg viewBox="121 66 273 366" {width} height={size} aria-hidden="true" focusable="false">
  <rect class="pole" x="134" y="92" width="26" height="336" rx="13" />
  <circle class="pole" cx="147" cy="92" r="22" />
  <path d="M160 118 C 230 92, 290 150, 390 118 L 390 286 C 290 318, 230 260, 160 286 Z" fill="#ff6b2c" />
  <path
    d="M206 236 L 262 170 L 318 218 L 352 162"
    stroke="#0f1b2d"
    stroke-width="11"
    stroke-linecap="round"
    fill="none"
  />
  <g fill="#0f1b2d">
    <circle cx="206" cy="236" r="17" />
    <circle cx="262" cy="170" r="17" />
    <circle cx="318" cy="218" r="17" />
  </g>
  <circle cx="352" cy="162" r="25" fill="#f7f3ea" stroke="#0f1b2d" stroke-width="11" />
</svg>

<style>
  svg {
    display: block;
    flex: none;
  }
  .pole {
    fill: var(--logo-pole);
  }
</style>
