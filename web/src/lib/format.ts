export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / Math.pow(1024, i);
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[i]}`;
}

export function formatBps(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return '0 B/s';
  if (bps < 1024) return `${bps.toFixed(0)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
}

/** Bytes per second as "14.0 Mbit", the way links are sold. Nothing measured: a dash. */
export function formatRate(bytes?: number): string {
  const b = (bytes ?? 0) * 8;
  if (b < 1) return '—';
  return b < 1000 ? `${b.toFixed(0)} bit` : b < 1e6 ? `${(b / 1e3).toFixed(0)} kbit` : b < 1e9 ? `${(b / 1e6).toFixed(1)} Mbit` : `${(b / 1e9).toFixed(1)} Gbit`;
}

export function formatUptime(sec: number): string {
  if (!Number.isFinite(sec) || sec < 0) return '0s';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = Math.floor(sec % 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export function formatNum(n: number): string {
  return Number.isFinite(n) ? n.toLocaleString('en-US') : '0';
}

/** "today", "3 days ago"; how old a downloaded list is. */
export function formatAge(ts: number): string {
  if (!ts) return 'never';
  const days = Math.floor((Date.now() / 1000 - ts) / 86400);
  return days < 1 ? 'today' : days === 1 ? '1 day ago' : `${days} days ago`;
}

/** "40 seconds", "12 minutes", "3 hours", "2 days" */
export function formatSince(ts: number): string {
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  const [n, unit] = s < 90 ? [s, 'second'] : s < 5400 ? [Math.round(s / 60), 'minute'] : s < 129600 ? [Math.round(s / 3600), 'hour'] : [Math.round(s / 86400), 'day'];
  return `${n} ${unit}${n === 1 ? '' : 's'}`;
}

export function formatUnixTime(ts: number): string {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  return d.toLocaleString('en-US', {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function hexToAscii(hex: string): string {
  if (!hex) return '';
  let out = '';
  for (let i = 0; i + 1 < hex.length; i += 2) {
    const b = parseInt(hex.slice(i, i + 2), 16);
    if (b === 10 || b === 13 || b === 9 || (b >= 32 && b <= 126)) {
      out += String.fromCharCode(b);
    } else {
      out += '.';
    }
  }
  return out;
}

export function severityClass(sev: string): string {
  const s = (sev || '').toLowerCase();
  if (s.includes('crit') || s.includes('fail') || s.includes('block')) return 'pill-critical';
  if (s.includes('high')) return 'pill-high';
  if (s.includes('med') || s.includes('warn') || s.includes('susp')) return 'pill-amber';
  if (s === 'low') return 'pill-steel';
  if (s.includes('low') || s.includes('pass') || s.includes('clean') || s.includes('ok')) return 'pill-signal';
  return 'pill-steel';
}

export function decodeIdsFlags(flags: number): string[] {
  const out: string[] = [];
  if (flags & (1 << 4)) out.push('Malware');
  if (flags & (1 << 5)) out.push('ARP Spoof');
  if (flags & (1 << 7)) out.push('C2');
  if (flags & (1 << 3)) out.push('Flood');
  if (flags & (1 << 2)) out.push('Brute');
  if (flags & (1 << 0)) out.push('Port Scan');
  if (flags & (1 << 6)) out.push('DNS');
  if (flags & (1 << 1)) out.push('Sweep');
  if (flags & (1 << 8)) out.push('Creds');
  if (flags & (1 << 9)) out.push('DHCP');
  return out;
}

export function decodeEvidenceBits(bits: number): string[] {
  const out: string[] = [];
  if (bits & (1 << 2)) out.push('REPEATED');
  if (bits & (1 << 0)) out.push('THRESHOLD');
  if (bits & (1 << 4)) out.push('PAYLOAD');
  if (bits & (1 << 3)) out.push('MULTI-PORT');
  if (bits & (1 << 1)) out.push('HANDSHAKE');
  if (bits & (1 << 5)) out.push('EXTERNAL');
  if (bits & (1 << 6)) out.push('KNOWN-BAD-PORT');
  return out;
}

export function decodeAegisActions(mask: number, rlDown?: number, rlUp?: number): Array<{ label: string; tone: string }> {
  const out: Array<{ label: string; tone: string }> = [];
  if (mask & (1 << 2)) out.push({ label: 'Isolate Device', tone: 'pill-critical' });
  if (mask & (1 << 4)) out.push({ label: 'Block Domain', tone: 'pill-critical' });
  if (mask & (1 << 3)) {
    const cap =
      rlDown || rlUp
        ? `Speed Cap ${((rlDown || 0) / 1000).toFixed(1)}/${((rlUp || 0) / 1000).toFixed(1)}M`
        : 'Speed Cap';
    out.push({ label: cap, tone: 'pill-high' });
  }
  if (mask & (1 << 1)) out.push({ label: 'Watch', tone: 'pill-amber' });
  if (mask & (1 << 5)) out.push({ label: 'Port Scan', tone: 'pill-amber' });
  if (mask & (1 << 6)) out.push({ label: 'Save Packets', tone: 'pill-amber' });
  if (mask & (1 << 0)) out.push({ label: 'Notify', tone: '' });
  if (mask & (1 << 7)) out.push({ label: 'Webhook', tone: 'pill-steel' });
  if (mask & (1 << 8)) out.push({ label: 'Playbook Chain', tone: 'pill-critical' });
  return out;
}

export function formatDuration(sec: number): string {
  if (!sec || sec <= 0) return 'Permanent';
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.round(sec / 60)}m`;
  return `${(sec / 3600).toFixed(1)}h`;
}

export function visibilityLabel(vis: string): { label: string; tone: string } {
  switch (vis) {
    case 'full_dpi_span':
      return { label: 'Mirror / SPAN DPI', tone: 'badge-signal' };
    case 'endpoint_agent':
      return { label: 'Endpoint Agent', tone: 'badge-signal' };
    case 'router_flow':
      return { label: 'Router Flow', tone: 'badge-steel' };
    case 'active_mitm':
      return { label: 'Active MITM', tone: 'badge-amber' };
    default:
      return { label: 'ARP discovery only', tone: '' };
  }
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  }
}
