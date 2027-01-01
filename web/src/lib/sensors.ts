import { copyToClipboard } from './format';
import { useToast } from '../components/ToastContext';

export interface Listener {
  running: boolean;
  port: number;
  mtls_required?: boolean;
  connected_agents: number;
  mtls_agents?: number;
  total_agents: number;
  events_rx: number;
  alerts_raised: number;
  /** connections turned away because every place was taken */
  refused?: number;
  max_agents?: number;
  /** only for an admin */
  token: string;
  cert_fp: string;
  ca_fp?: string;
  status: string;
}
export interface Cert {
  serial: string;
  cn: string;
  issued_at: number;
  expires_at: number;
  revoked: boolean;
  revoked_at: number;
  reason: string;
}
export interface Pki {
  ca: { ready: boolean; mtls_required: boolean; issued_count: number; active_count: number; revoked_count: number; pending_tokens: number; ca_fp: string; server_fp: string };
  certs: Cert[];
}
export interface Flows {
  running: boolean;
  netflow_port: number;
  sflow_port: number;
  flows_v5: number;
  flows_v9: number;
  flows_ipfix: number;
  flows_sflow: number;
  flows_ipv6?: number;
  dropped_unauthorized?: number;
  observed_hosts: number;
  allowlist?: string[];
  last_exporter: string;
  status: string;
}
/** A log of Suricata or Zeek that Ashwire follows */
export interface LogSource {
  kind: 'suricata' | 'zeek';
  name: string;
  path: string;
  flows: boolean;
  ok: boolean;
  status: string;
  lines: number;
  alerts: number;
  repeats: number;
  connections: number;
  broken: number;
  last: number;
}
export type SwitchKind = 'snmp3' | 'snmp2' | 'aruba_cx' | 'mikrotik' | 'unifi';
export const SWITCH_KINDS: Record<SwitchKind, { name: string; what: string }> = {
  snmp3: { name: 'SNMP 3', what: 'For Cisco, HPE, H3C, Huawei, Extreme, Dell and most others. Signed and encrypted. The user needs the right to write.' },
  snmp2: { name: 'SNMP 2c', what: 'For the same switches, if they know no version 3. The community crosses the network readable: use it only in a network of its own for the switches.' },
  aruba_cx: { name: 'Aruba CX', what: 'Over its REST interface: "https-server rest access-mode read-write" on the switch.' },
  mikrotik: { name: 'MikroTik', what: 'RouterOS 7 with the service www-ssl. The user needs the policies read, write and rest-api.' },
  unifi: { name: 'UniFi', what: 'Through the UniFi console, with a local account. It blocks the device itself, on cable and on Wi-Fi.' },
};
export interface NetSwitch {
  id: number;
  kind: SwitchKind;
  name: string;
  host: string;
  port: number;
  user: string;
  site: string;
  sha256: boolean;
  automatic: boolean;
  pin: string;
  looked: number;
  ok: boolean;
  model: string;
  status: string;
}
export interface ClosedPort {
  ip: string;
  mac: string;
  port: string;
  switch: string;
  by_aegis: boolean;
  at: number;
}
export interface Probe {
  id: number;
  name: string;
  endpoint: string;
  connected: boolean;
  use_tcp: boolean;
  use_tls: boolean;
  cert_fp?: string;
  events_rx?: number;
  remote_packets: number;
  remote_alerts: number;
  remote_flows?: number;
  remote_hosts?: number;
  status: string;
}

export const flowsOf = (f?: Flows) => (f ? f.flows_v5 + f.flows_v9 + f.flows_ipfix + f.flows_sflow : 0);

/** Copies and says so. */
export function useCopy() {
  const { push } = useToast();
  return async (text: string, what: string) => push((await copyToClipboard(text)) ? `${what} copied` : 'The browser did not allow copying', 'ok');
}
