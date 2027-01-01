export interface AuthMe {
  authenticated: boolean;
  setup_required: boolean;
  demo_mode: boolean;
  username?: string;
  role?: 'admin' | 'analyst' | string;
  csrf_token?: string;
  two_step?: boolean;
  recovery_left?: number;
}

export interface NetInterface {
  name: string;
  ip: string;
  mac: string;
  cidr: string;
  kind: string;
  operstate?: string;
  is_up: boolean;
  is_default: boolean;
}

export interface SetupStatus {
  admin_configured: boolean;
  demo_mode: boolean;
  capture_iface: string;
  capture_mode: string;
  visibility_sources: {
    local_pcap: boolean;
    agents_connected: number;
    netflow_active: boolean;
    probes_connected: number;
  };
  interfaces: NetInterface[];
}

export interface SystemStatus {
  version: string;
  platform: string;
  demo_mode: boolean;
  uptime_sec: number;
  lan_ip: string;
  local_iface: string;
  gateway_ip: string;
  network_range: string;
  https_port: number;
  cert_fp: string;
  key_pin: string;
  capture_mode: number;
  /** is the sensor itself all right? */
  capture?: { state: 'off' | 'ok' | 'lost'; error: string; since: number; restarts: number; last_frame_ts: number; drop_pct: number; load_pct: number; more?: Array<{ iface: string; state: 'off' | 'ok' | 'lost'; error: string; packets: number }> };
  /** the MAC address of the router; `new_mac` waits for an answer when the state is not ok */
  gateway?: { state: 'ok' | 'changed' | 'adopted'; ip: string; mac: string; trusted_mac: string; new_mac: string; since: number };
  mirror_suspected: boolean;
  mitm_running: boolean;
  capture_policy: 'passive' | 'mirror' | 'redirect';
  redirect_candidates: number;
  redirect_limit: number;
  /** wanted, but over the limit: their rules have no effect */
  redirect_skipped: number;
  device_count: number;
  watchlist_count: number;
  packets_processed: number;
  total_alerts: number;
  open_alerts: number;
  agents_online: number;
  probes_online: number;
  netflow_running: boolean;
  aegis_mode: string;
  aegis_pending: number;
  aegis_active: number;
  storage_ready: boolean;
  db_bytes: number;
  ws_clients: number;
  restore?: RestoreReport;
}

/** What the last engine start put back into force. */
export interface RestoreReport {
  started_ts: number;
  last_alive_ts: number;
  clean_stop: boolean;
  items: Array<{
    what: string;
    state: 'ok' | 'waiting' | 'off' | 'failed';
    done: number;
    total: number;
    detail: string;
  }>;
}

export interface DeviceItem {
  ip: string;
  mac: string;
  hostname: string;
  vendor: string;
  type: string;
  is_gateway: boolean;
  is_local: boolean;
  risk: number;
  risk_label?: string;
  watched: boolean;
  arp_blocked: boolean;
  /** its port at the switch is closed by Ashwire */
  port_closed?: boolean;
  /** no tool may block, redirect, limit or scan it */
  hands_off?: boolean;
  visibility: string;
  scope_mode: string;
  passive_sources?: string;
  passive_os_hint?: string;
  passive_services?: string;
  ipv6?: string[];
  /** The rest is missing for a blocked address that the scan does not find. */
  redirected?: boolean;
  attack_score?: number;
  /** the two parts of `risk`: up to 65 for behaviour, up to 35 for ports and CVEs */
  risk_warden?: number;
  risk_sonar?: number;
  bps_in?: number;
  bps_out?: number;
  zone_id?: number;
  zone_by_hand?: boolean;
  model?: string;
  vendor_class?: string;
  switch_name?: string;
  switch_port?: string;
  mgmt_ip?: string;
}

/** Where devices are: a floor or a department. */
export interface Zone {
  id: number;
  name: string;
  building: string;
  level: number;
  devices: number;
  ranges: string[];
}

export interface DeviceHistory {
  ip: string;
  mac: string;
  first_seen: number;
  last_seen: number;
  addresses: Array<{ ip: string; since: number }>;
  scans: Array<{
    ts: number;
    ip: string;
    open_ports: number;
    vulns: number;
    os_guess: string;
    /** false: nothing earlier of this device to compare with */
    compared: boolean;
    vulns_change: number;
    opened: number[];
    closed: number[];
  }>;
}

export interface BlockedDeviceEntry {
  ip: string;
  mac: string;
  blocked_at: string;
}

export interface ScanStatsInfo {
  sent: number;
  replies: number;
  neighbors: number;
  passive_hosts: number;
  send_errors: number;
  rounds: number;
  pps: number;
  elapsed_ms: number;
  used_fallback: boolean;
  last_error: string;
  scan_count: number;
}

export interface DevicesResponse {
  local_ip: string;
  gateway_ip: string;
  local_iface: string;
  network_range: string;
  arp_block_ready?: boolean;
  blocked_devices?: BlockedDeviceEntry[];
  devices: DeviceItem[];
  scan_stats?: ScanStatsInfo;
  scan_log?: string[];
}

export interface VisibilitySummary {
  total_devices: number;
  monitored_devices: number;
  unmonitored_devices: number;
  coverage_percent: number;
  full_dpi_span: number;
  endpoint_agent: number;
  router_flow: number;
  active_mitm: number;
  arp_only: number;
}

export interface AtlasNode {
  id: number;
  key: string;
  ip: string;
  mac: string;
  label: string;
  hostname?: string;
  vendor: string;
  device_type?: string;
  os_guess?: string;
  ipv6?: string[];
  kind: number;
  is_gateway: boolean;
  is_local: boolean;
  is_monitored?: boolean;
  is_mitm_target?: boolean;
  is_blocked: boolean;
  is_rate_limited: boolean;
  tx_bytes?: number;
  rx_bytes?: number;
  bps_in: number;
  bps_out: number;
  pps: number;
  dominant_proto?: string;
  attack_score: number;
  victim_score: number;
  ids_flags?: number;
  alert_count?: number;
  max_sev?: number;
  open_ports?: number;
  vuln_count?: number;
  crit_vulns?: number;
  max_cvss?: number;
  arb_rule_count?: number;
  rl_down_kbps?: number;
  rl_up_kbps?: number;
  aegis_protected?: boolean;
  aegis_active_count?: number;
  aegis_pending_count?: number;
  country: string;
  city?: string;
  isp?: string;
  asn?: string;
  org: string;
  domain: string;
  ptr_host?: string;
  service_hint?: string;
  risk_score: number;
  risk_label?: string;
  peer_count?: number;
  top_domains?: string[];
  top_alerts?: string[];
  open_port_list?: string[];
  ext_lan_peers?: string[];
}

export interface AtlasEdge {
  src: number;
  dst: number;
  proto: string;
  bps: number;
  is_threat: boolean;
  is_blocked: boolean;
}

export interface AtlasAttackPath {
  killchain: number;
  max_score: number;
  summary: string;
  hops: string[];
}

export interface AtlasGraphResponse {
  summary: {
    lan_count: number;
    lan_total?: number;
    ext_count: number;
    active_flows: number;
    threat_nodes: number;
    blocked_nodes: number;
    total_bps: number;
    total_pps: number;
    mmdb_loaded?: boolean;
    dbip_busy?: boolean;
    dbip_msg?: string;
  };
  nodes: AtlasNode[];
  edges: AtlasEdge[];
  attack_paths: AtlasAttackPath[];
}

export interface WardenAlert {
  index: number;
  seq: number;
  timestamp: string;
  sig_name: string;
  severity: string;
  score: number;
  confidence: number;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  direction: string;
  mitre_tactic: string;
  mitre_id: string;
  sensor_id: string;
  process_name: string;
  process_pid: number;
  username: string;
  status: number;
  note: string;
  description: string;
  evidence_pcap: string;
  evidence_bits?: number;
  fp_reason?: string;
  /** more speaks against it than for it */
  doubtful?: boolean;
  /** it went on while the alert was open */
  repeats?: number;
  last_at?: number;
}

export interface WardenAlertsResponse {
  alerts: WardenAlert[];
  total: number;
  /** all alerts not marked as a false alarm, whatever the filter */
  open: { critical: number; high: number; medium: number; low: number; total: number; hidden?: number };
  /** the engine leaves doubtful alerts out of every list and count */
  hide_doubtful?: boolean;
  stats: { packets: number; alerts: number; suppressed: number; rules?: number };
}

/** "False alarm", said by a person: the same alert of the same device comes in closed. */
export interface WardenVerdict {
  sig: string;
  /** MAC or IP address */
  who: string;
  severity: string;
  since: number;
  until: number;
  held: number;
  last: number;
}

export interface WardenSuppressRule {
  id: number;
  sig_pattern: string;
  host_ip: string;
  extra: string;
  reason: string;
  created_at: number;
}

export interface WardenRiskyResponse {
  /** all hosts with traffic; `hosts` lists the most relevant ones */
  host_count: number;
  at_risk: number;
  hosts: Array<{
    ip: string;
    hostname: string;
    attack_score: number;
    victim_score: number;
    risk?: number;
    risk_label?: string;
    flags: number;
    status: string;
    sent_pkts: number;
    recv_pkts: number;
    unique_ips?: number;
    unique_ports?: number;
  }>;
  incidents: Array<{
    attacker_ip: string;
    victim_ip: string;
    alert_count: number;
    killchain: number;
    worst_severity: string;
    max_score: number;
    last_sig: string;
    last_seen: number;
  }>;
}

export interface WardenRulesInfo {
  ext_rules_loaded: number;
  ext_rules_skipped: number;
  ioc_count: number;
  ti_ips: number;
  ti_domains: number;
  ti_ja3: number;
  ti_ja3s: number;
  ti_cidrs: number;
  ti_syncing: boolean;
  ti_status: string;
  auto_update?: boolean;
  feeds?: Array<{
    name: string;
    state: 'waiting' | 'ok' | 'failed' | 'needs_key' | 'off';
    entries: number;
    updated: number;
    error: string;
  }>;
}

export interface WardenStoryHop {
  src_ip: string;
  dst_ip: string;
  sig: string;
  tactic: string;
  mitre_id: string;
  severity: string;
  ts: number;
}

export interface WardenStoryline {
  story_id: number;
  root_attacker: string;
  hosts: string[];
  host_count: number;
  tactic_count: number;
  tactics: string[];
  killchain: number;
  alert_count: number;
  worst_severity: string;
  max_score: number;
  first_seen: number;
  last_seen: number;
  /** more devices take part than `hosts` can hold */
  hosts_more?: boolean;
  narrative: string;
  hops: WardenStoryHop[];
}

export interface WardenStorylinesResponse {
  count: number;
  storylines: WardenStoryline[];
}

export interface WardenMitreTacticCell {
  id: string;
  name: string;
  builtin_rules: number;
  ext_rules: number;
  total_rules: number;
  alert_count: number;
  crit_count: number;
  coverage: 'STRONG' | 'PARTIAL' | 'BLIND_SPOT' | string;
}

export interface WardenMitreHeatmapResponse {
  total_tactics: number;
  covered_tactics: number;
  strong_tactics: number;
  partial_tactics: number;
  blind_spots: number;
  total_rules: number;
  total_alerts: number;
  tactics: WardenMitreTacticCell[];
}

export interface WardenBehaviorProfile {
  host_ip: string;
  first_seen: number;
  samples: number;
  baseline_ready: boolean;
  edge_count: number;
  fp_count: number;
  proc_count: number;
  country_count: number;
  asn_count: number;
  upload_count: number;
  upload_mean: number;
  active_hours_mask: number;
  dow_mask: number;
  countries: string;
  procs: string;
}

export interface WardenBeaconEntry {
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  domain: string;
  samples: number;
  median_sec: number;
  jitter_pct: number;
  fft_score: number;
  size_cv: number;
  score: number;
  alerted: boolean;
  /** 0 tracking, 1 timing only, 2 suspicious, 3 C2 evidence */
  level: number;
  last_seen: number;
}

export interface WardenBehaviorResponse {
  stats: {
    ready: boolean;
    profiled_hosts: number;
    learned_edges: number;
    learning_sec: number;
    tracked_beacons: number;
    alerted_beacons: number;
    whitelist_count: number;
    anomalies_raised: number;
    batch_flushes: number;
  };
  profiles: WardenBehaviorProfile[];
  beacons: WardenBeaconEntry[];
  whitelist?: string[];
}

export interface SiphonPacketSummary {
  num: number;
  ts: number;
  src_ip: string;
  src_port: string;
  dst_ip: string;
  dst_port: string;
  protocol: string;
  length: number;
  flags: string;
  domain: string;
  info: string;
}

export interface SiphonPacketDetail {
  num: number;
  ts: number;
  src_ip: string;
  src_port: string;
  dst_ip: string;
  dst_port: string;
  src_mac: string;
  dst_mac: string;
  protocol: string;
  length: number;
  ttl: number;
  info: string;
  layers: Array<{
    name: string;
    summary: string;
    offset: number;
    length: number;
    fields: string;
  }>;
  raw_hex: string;
}

export interface SonarAuditFinding {
  target_ip: string;
  port: number;
  id: string;
  severity: string;
  title: string;
  evidence: string;
  recommendation: string;
}

export interface SonarTargetSummary {
  target_ip: string;
  scan_type: string;
  is_scanning: boolean;
  scan_complete: boolean;
  open_count: number;
  total_scanned: number;
  total_target_ports: number;
  total_vulns: number;
  crit_vulns: number;
  max_cvss: number;
  results_overflow: number;
  cancelled: boolean;
  limits: SonarLimit[];
}
/** what a scan could not do as asked */
export type SonarLimit = 'connect' | 'raw' | 'mac' | 'decoy';

export interface SonarTargetDetail {
  target_ip: string;
  os_guess: string;
  os_confidence: number;
  open_count: number;
  closed_count?: number;
  filtered_count?: number;
  open_filtered_count?: number;
  total_scanned?: number;
  total_target_ports?: number;
  scan_time_sec?: number;
  actual_pps?: number;
  total_vulns: number;
  max_cvss: number;
  is_scanning: boolean;
  scan_type?: string;
  results_overflow?: number;
  cancelled?: boolean;
  limits?: SonarLimit[];
  ports: Array<{
    port: number;
    status: string;
    service: string;
    product: string;
    version: string;
    info: string;
    banner?: string;
    rtt_ms?: number;
    ttl?: number;
    method?: string;
    version_confidence?: number;
    is_ssl: boolean;
    vulns: Array<{
      cve: string;
      severity: string;
      cvss: number;
      kev: boolean;
      epss: number;
      match_confidence?: number;
      affected_range?: string;
      summary: string;
      recommendation?: string;
    }>;
  }>;
}

export interface ArbiterRule {
  index: number;
  ip: string;
  domain: string;
  mode: number;
  enabled: boolean;
  /** blocking is paused, but AEGIS set this one and it works */
  over_pause?: boolean;
  hits: number;
  /** unix time, 0 = never */
  last_hit: number;
}

export interface ArbiterObservation {
  ip: string;
  domain: string;
  kind: number;
  count: number;
  last_seen: number;
  blocked: boolean;
}

export interface ArbiterRateLimit {
  ip: string;
  down_kbps: number;
  up_kbps: number;
  applied: boolean;
  error: number;
  error_text: string;
}

export interface AegisModeInfo {
  mode: number;
  mode_name: string;
  rule_count: number;
  enabled_rules: number;
  pending_count: number;
  active_count: number;
  safelist_count: number;
  baseline_count?: number;
  total_triggers: number;
  total_applied?: number;
  total_reverted: number;
  total_expired?: number;
  event_driven_active?: boolean;
  event_driven_hits?: number;
  avg_latency_ms?: number;
  webhook_queued?: number;
  webhook_sent?: number;
  webhook_failed?: number;
  refcounted_blocks?: number;
}

export interface AegisRule {
  id: number;
  name: string;
  enabled: boolean;
  trigger: number;
  trigger_name: string;
  min_sev: number;
  min_conf: number;
  threshold_val?: number;
  pattern: string;
  target_ip?: string;
  action_domain?: string;
  webhook_url?: string;
  webhook_fmt?: string;
  has_webhook_auth?: boolean;
  rl_down_kbps?: number;
  rl_up_kbps?: number;
  actions: number;
  ttl_sec: number;
  cooldown_sec: number;
  trigger_count: number;
  /** unix time, 0 = not since Ashwire started */
  last_triggered: number;
}

export interface AegisEvent {
  id: number;
  created_ts: number;
  expires_ts: number;
  status: number;
  status_name: string;
  rule_name: string;
  target_ip: string;
  target_mac: string;
  domain: string;
  detail: string;
  outcome: string;
  /** what the rule asked for */
  actions: number;
  /** what was really done */
  applied: number;
  rule_id: number;
  trigger: number;
  rl_down_kbps: number;
  rl_up_kbps: number;
  /** the recording in the evidence folder, '' = none */
  pcap: string;
}

export interface DossierHostItem {
  ip: string;
  mac: string;
  hostname: string;
  vendor: string;
  device_type?: string;
  os_guess?: string;
  discovered_at?: number;
  last_seen?: number;
  bps_in?: number;
  bps_out?: number;
  is_gateway?: boolean;
  is_local?: boolean;
  is_arp_blocked?: boolean;
  risk_warden?: number;
  risk_sonar?: number;
  measured?: boolean;
  port_scanned?: boolean;
  /** when the last port scan ended, 0 if never */
  scanned_at?: number;
  traffic_seen?: boolean;
  risk_total: number;
  risk_label: string;
  risk_reasons?: string;
  alert_total: number;
  open_ports: number;
  vuln_total: number;
  max_cvss?: number;
  analyst_tag: string;
  analyst_note: string;
  ports?: Array<{
    port: number;
    service: string;
    product: string;
    version: string;
    info: string;
    is_ssl: boolean;
  }>;
  cves?: Array<{
    port: number;
    cve_id: string;
    severity: string;
    cvss: number;
    description: string;
    recommendation: string;
    kev: boolean;
    epss: number;
  }>;
}

export interface DossierSummary {
  posture_grade: string;
  posture_basis?: string;
  risk_avg: number;
  risk_max: number;
  host_count: number;
  total_hosts?: number;
  cnt_critical: number;
  cnt_high: number;
  cnt_medium: number;
  cnt_low: number;
  cnt_clean: number;
  cnt_unmeasured?: number;
  total_open_ports: number;
  total_vulns: number;
  total_alerts: number;
  hosts: DossierHostItem[];
  recommendations: Array<{
    priority: number;
    category: string;
    host_ip: string;
    title: string;
    action: string;
  }>;
  timeline: Array<{
    ts: number;
    time_str: string;
    source: string;
    severity: number;
    host_ip: string;
    title: string;
    detail: string;
  }>;
}

export interface DossierCheck {
  index: number;
  domain: string;
  cis_v8: string;
  iso_27001: string;
  nis2_kvkk: string;
  status: string;
  evidence: string;
  remediation: string;
}

export interface BootstrapTokenResp {
  token: string;
  expires_at: number;
  max_uses: number;
  windows_cmd: string;
  linux_cmd: string;
  macos_cmd?: string;
  probe_cmd: string;
}

export interface AgentHost {
  agent_id: string;
  reported_ip?: string;
  connected: boolean;
  hostname: string;
  os: string;
  ip: string;
  mac: string;
  mtls_verified?: boolean;
  cert_serial?: string;
  cert_cn?: string;
  telemetry_mode?: string;
  active_conns: number;
  listen_ports: number;
  events_rx: number;
  alerts_raised: number;
  tx_bytes?: number;
  rx_bytes?: number;
  last_seen: number;
}

export interface AgentExecItem {
  ts: number;
  hostname: string;
  agent_ip: string;
  pid: number;
  ppid: number;
  proc: string;
  pproc: string;
  user: string;
  exe: string;
  cmdline: string;
  sha256: string;
  suspicious: boolean;
}
