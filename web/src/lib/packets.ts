import type { SiphonPacketSummary } from './types';

export interface PacketsAnswer {
  filter_valid: boolean;
  /** 0 off, 1 only connections of this computer, 2 packets */
  capture_mode: number;
  ring_total: number;
  matched: number;
  bpf: string;
  recording: boolean;
  record_bytes: number;
  record_path: string;
  arp_spoof_running: boolean;
  arp_spoof_targets: number;
  ipv4_fwd: number;
  ipv6_fwd: number;
  mirror_suspected: boolean;
  dai_warning: boolean;
  own_mac: string;
  /** "ip|mac|protocol" of the last senders, the newest first */
  activity_slots: string;
  loaded_pcap: null | { filename: string; source: string; mode: string; packets: number; bytes: number; alerts: number; hosts: number; span_sec: number };
  packets: SiphonPacketSummary[];
  stats: Record<'total' | 'tcp' | 'udp' | 'dns' | 'tls' | 'http' | 'arp' | 'icmp' | 'dhcp' | 'pcap_recv' | 'pcap_drop' | 'pcap_ifdrop', number>;
}

export interface Conversation {
  ip_a: string;
  ip_b: string;
  proto: string;
  top_app: string;
  top_port: number;
  total_pkts: number;
  total_bytes: number;
  pkts_ab: number;
  pkts_ba: number;
  bytes_ab: number;
  bytes_ba: number;
  first_ts: number;
  last_ts: number;
}

export interface Bucket {
  t: number;
  pkts: number;
  bytes: number;
  tcp: number;
  udp: number;
  web: number;
  dns: number;
}

/** What a capture file showed when it was played apart from the live network. */
export interface SandboxReport {
  packets: number;
  bytes: number;
  span_sec: number;
  alert_count: number;
  beacon_count: number;
  alerts: Array<{ ts: string; sig_name: string; severity: string; src_ip: string; dst_ip: string; dst_port: number; mitre_tactic: string; mitre_id: string; description: string }>;
  beacons: string[];
}

export interface StreamEnds {
  ip_a: string;
  port_a: string;
  ip_b: string;
  port_b: string;
}

/* A stream has an address too: "stream:10.0.0.5,51000,10.0.0.1,443". IPv6 has colons, so commas. */
export const streamParam = (e: StreamEnds) => `stream:${e.ip_a},${e.port_a},${e.ip_b},${e.port_b}`;
export function readStream(param: string): StreamEnds {
  const [ip_a = '', port_a = '', ip_b = '', port_b = ''] = param.startsWith('stream:') ? param.slice(7).split(',') : [];
  return { ip_a, port_a, ip_b, port_b };
}

export const clock = (ts: number, ms = true) => {
  const d = new Date(ts * 1000);
  return `${d.toLocaleTimeString('en-GB')}${ms ? `.${String(d.getMilliseconds()).padStart(3, '0')}` : ''}`;
};
