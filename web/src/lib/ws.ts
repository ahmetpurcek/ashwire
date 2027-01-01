export type WsChannel =
  | 'alerts'
  | 'devices'
  | 'siphon_live'
  | 'aegis_events'
  | 'sonar_progress'
  | 'system_metrics';

export interface WsEventItem {
  seq: number;
  type: string;
  data: any;
}

type Listener = (ev: WsEventItem) => void;
type StatusListener = (connected: boolean) => void;

class AshwireSocket {
  private ws: WebSocket | null = null;
  private listeners = new Set<Listener>();
  private statusListeners = new Set<StatusListener>();
  private channels = new Set<WsChannel>(['alerts', 'devices', 'aegis_events', 'system_metrics']);
  private timer: number | null = null;
  private active = false;
  private connected = false;

  start() {
    if (this.active) return;
    this.active = true;
    this.connect();
  }

  stop() {
    this.active = false;
    if (this.timer) {
      window.clearTimeout(this.timer);
      this.timer = null;
    }
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
    this.setConnected(false);
  }

  isConnected(): boolean {
    return this.connected;
  }

  setChannels(chs: WsChannel[]) {
    this.channels = new Set(chs);
    this.sendSub();
  }

  subscribe(fn: Listener): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  onStatus(fn: StatusListener): () => void {
    this.statusListeners.add(fn);
    fn(this.connected);
    return () => this.statusListeners.delete(fn);
  }

  private setConnected(val: boolean) {
    if (this.connected === val) return;
    this.connected = val;
    this.statusListeners.forEach((fn) => fn(val));
  }

  private sendSub() {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ op: 'subscribe', channels: Array.from(this.channels) }));
    }
  }

  private connect() {
    if (!this.active) return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${proto}//${window.location.host}/ws/live`;
    try {
      const ws = new WebSocket(url);
      this.ws = ws;
      /* An old socket can close after a new one was opened. It has no say any more. */
      ws.onopen = () => {
        if (this.ws !== ws) return;
        this.setConnected(true);
        this.sendSub();
      };
      ws.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(msg.data);
          if (parsed?.type === 'batch' && Array.isArray(parsed.events)) {
            for (const ev of parsed.events) {
              this.listeners.forEach((fn) => fn(ev));
            }
          }
        } catch {
          // ignore malformed frame
        }
      };
      ws.onclose = () => {
        if (this.ws !== ws) return;
        this.setConnected(false);
        this.ws = null;
        if (this.active) {
          this.timer = window.setTimeout(() => this.connect(), 2500);
        }
      };
      ws.onerror = () => {
        ws.close();
      };
    } catch {
      this.setConnected(false);
      if (this.active) {
        this.timer = window.setTimeout(() => this.connect(), 3000);
      }
    }
  }
}

export const ashWs = new AshwireSocket();
