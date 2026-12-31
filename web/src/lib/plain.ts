import type { SiphonPacketSummary } from './types';

/** What a packet does, for the picture in front of the sentence. */
export type Deed = 'ask' | 'answer' | 'open' | 'end' | 'locked' | 'clear' | 'data' | 'net';
export interface Plain {
  text: string;
  deed: Deed;
}

/** Ports people know by name. The engine knows more, but writes them only into an opened packet. */
const SERVICE: Record<string, string> = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'mail', 53: 'DNS', 80: 'web', 110: 'mail', 139: 'file sharing', 143: 'mail', 443: 'secure web', 445: 'file sharing', 502: 'Modbus', 1883: 'MQTT', 3306: 'MySQL', 3389: 'remote desktop', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 8080: 'web' };
const port = (p: string) => (SERVICE[p] ? `port ${p} (${SERVICE[p]})` : `port ${p}`);
const bytes = (n: number) => `${n.toLocaleString('en')} byte${n === 1 ? '' : 's'}`;
/* the word after a key in the engine's line: "path=\\nas\share" */
const after = (s: string, key: string) => new RegExp(`${key}=(.+?)(?: \\w+=| Len=| RemLen=|$)`).exec(s)?.[1] ?? '';

const SMB: Record<string, string> = { NEGOTIATE: 'Agrees on the version of file sharing', SESSION_SETUP: 'Signs in to file sharing', LOGOFF: 'Signs out of file sharing', TREE_DISCONNECT: 'Leaves the shared folder', CLOSE: 'Closes the file', READ: 'Reads from the file', WRITE: 'Writes to the file', QUERY_DIRECTORY: 'Lists the folder', QUERY_INFO: 'Asks for file details', SET_INFO: 'Changes file details', ECHO: 'Checks that the file server is there' };
const KRB: Record<string, [string, Deed]> = { 'AS-REQ': ['Asks to sign in (Kerberos)', 'ask'], 'AS-REP': ['Answers the sign-in (Kerberos)', 'answer'], 'TGS-REQ': ['Asks for a ticket to a service (Kerberos)', 'ask'], 'TGS-REP': ['Hands out a ticket (Kerberos)', 'answer'], 'AP-REQ': ['Shows its ticket (Kerberos)', 'ask'], 'AP-REP': ['Accepts the ticket (Kerberos)', 'answer'], 'KRB-ERROR': ['Refuses (Kerberos)', 'end'] };
const DHCP: Record<string, [string, Deed]> = { DISCOVER: ['Asks for an IP address', 'ask'], OFFER: ['Offers the address', 'answer'], REQUEST: ['Wants to use the offered address', 'ask'], ACK: ['Confirms the address', 'answer'], NAK: ['Refuses the address', 'end'], RELEASE: ['Gives its address back', 'end'], DECLINE: ['Turns the address down', 'end'], INFORM: ['Asks for network settings', 'ask'] };
const ICMP: Array<[string, string, Deed]> = [
  ['Echo Request', 'Pings it, to see if it is there', 'ask'],
  ['Echo Reply', 'Answers the ping', 'answer'],
  ['Destination Unreachable', 'Reports that something cannot be reached', 'end'],
  ['Time Exceeded', 'Reports that a packet took too many hops', 'end'],
  ['Packet Too Big', 'Reports that a packet was too big', 'end'],
  ['Redirect', 'Tells it to send through another router', 'net'],
  ['Router Solicitation', 'Looks for a router', 'ask'],
  ['Router Advertisement', 'Announces itself as a router', 'net'],
  ['Neighbor Solicitation', 'Looks for a neighbour', 'ask'],
  ['Neighbor Advertisement', 'Says where it is', 'answer'],
];

/**
 * One packet as a sentence about its sender. Only what the engine read is said: `info` is the
 * line of its dissector (src/siphon/siphon.c). What has no sentence here keeps that line.
 */
export function plain(p: Pick<SiphonPacketSummary, 'protocol' | 'info' | 'domain' | 'dst_port' | 'src_port' | 'flags'>, name: (ip: string) => string = (x) => x): Plain {
  const i = p.info, say = (text: string, deed: Deed): Plain => ({ text, deed });
  const site = p.domain || /\[(?:SNI|Host): ([^\]]+)\]/.exec(i)?.[1] || '';
  switch (p.protocol) {
    case 'ARP': {
      const who = /^Who has (\S+)\? Tell (\S+)/.exec(i);
      if (who) return who[1] === who[2] ? say('Announces its own address', 'net') : say(`Looks for ${name(who[1])} on the local network`, 'ask');
      const at = /^\S+ is at (\S+)/.exec(i);
      return at ? say(`Says that its hardware address is ${at[1]}`, 'answer') : say(i, 'net');
    }
    case 'ICMP':
    case 'ICMPv6': {
      const m = ICMP.find(([k]) => i.startsWith(k));
      return m ? say(m[1], m[2]) : say(i, 'net');
    }
    case 'DNS': {
      const m = /^(Query|Response) TX=\S+ (\S+) Q=\d+ R=(\d+)/.exec(i);
      if (!m) return say(i, 'ask');
      if (m[1] === 'Query') return say(`Looks up ${m[2]}`, 'ask');
      return say(Number(m[3]) ? `Answers the lookup of ${m[2]}` : `Has no answer for ${m[2]}`, Number(m[3]) ? 'answer' : 'end');
    }
    case 'mDNS':
    case 'LLMNR': {
      const m = /^(Query|Response) (\S+)/.exec(i);
      return m ? say(m[1] === 'Query' ? `Looks for ${m[2]} on the local network` : `Announces ${m[2]}`, m[1] === 'Query' ? 'ask' : 'net') : say(i, 'net');
    }
    case 'TLS':
      if (/Application Data/.test(i)) return say('Sends encrypted data', 'locked');
      if (/Change Cipher Spec/.test(i)) return say('Switches to encryption', 'locked');
      if (/ Alert /.test(i)) return say('Sends a notice of the encryption (TLS alert)', 'locked');
      if (/Handshake/.test(i)) return site ? say(`Opens an encrypted connection to ${site}`, 'open') : say('Agrees on the encryption', 'locked');
      return say(i, 'locked');
    case 'QUIC':
      return site ? say(`Opens an encrypted connection to ${site} (QUIC)`, 'open') : say('Sends encrypted data (QUIC)', 'locked');
    case 'HTTP': {
      const req = /^([A-Z]+) (\S+)/.exec(i), res = /^HTTP\/\S+ (.+?)(?: \[Host:|$)/.exec(i);
      if (res) return say(`Answers "${res[1]}", not encrypted`, 'clear');
      if (!req) return say(i, 'clear');
      const what = `${site}${req[2].startsWith('/') ? req[2] : ` ${req[2]}`}`;
      return say(`${req[1] === 'GET' ? 'Fetches' : req[1] === 'POST' || req[1] === 'PUT' ? 'Sends data to' : `${req[1]}:`} ${what}, not encrypted`, 'clear');
    }
    case 'DHCP': {
      const kind = i.split(' ')[0], to = /→ (\S+)/.exec(i)?.[1] ?? '', m = DHCP[kind];
      return m ? say(/OFFER|^ACK/.test(kind) && to && to !== '0.0.0.0' ? `${m[0]} ${to}` : m[0], m[1]) : say(i, 'net');
    }
    case 'NTP':
      return / Client /.test(i) ? say('Asks for the time', 'ask') : / Server /.test(i) ? say('Answers with the time', 'answer') : say(i, 'net');
    case 'SSDP':
      return i.startsWith('M-SEARCH') ? say('Looks for devices on the local network', 'ask') : i.startsWith('NOTIFY') ? say('Announces itself to the local network', 'net') : say('Answers a search on the local network', 'answer');
    case 'NetBIOS': {
      const n = after(i, 'name');
      return n ? say(`Looks for the computer ${n}`, 'ask') : say(i, 'net');
    }
    case 'SNMP': {
      const kind = i.split(' ')[1] ?? '';
      if (kind === 'SetRequest') return say('Changes a setting of the device (SNMP)', 'clear');
      if (/^Get(Request|Next|Bulk)/.test(kind)) return say('Asks for the state of the device (SNMP)', 'ask');
      if (kind === 'GetResponse') return say('Answers with its state (SNMP)', 'answer');
      return /^(Trap|Inform)/.test(kind) ? say('Reports an event (SNMP)', 'net') : say(i, 'net');
    }
    case 'SSH':
      if (i.startsWith('SSH-')) return say(`Introduces itself as ${i.replace(/^SSH-[\d.]+-/, '')} (SSH)`, 'open');
      if (/KEXINIT|NEWKEYS/.test(i)) return say('Agrees on the encryption (SSH)', 'locked');
      if (/DISCONNECT/.test(i)) return say('Ends the SSH connection', 'end');
      return say('Sends encrypted data (SSH)', 'locked');
    case 'SMB1':
      return say('Uses an outdated version of file sharing (SMB1)', 'clear');
    case 'SMB2': {
      const [, cmd = '', side = ''] = i.split(' ');
      if (side === 'Response') return say(SMB[cmd] ? `Answers: ${SMB[cmd][0].toLowerCase()}${SMB[cmd].slice(1)}` : 'Answers (file sharing)', 'answer');
      if (cmd === 'TREE_CONNECT') return say(`Opens the shared folder ${after(i, 'path')}`.trim(), 'open');
      if (cmd === 'CREATE') return say(after(i, 'file') ? `Opens the file ${after(i, 'file')}` : 'Opens a file', 'open');
      return SMB[cmd] ? say(SMB[cmd], cmd === 'LOGOFF' || cmd === 'CLOSE' ? 'end' : 'data') : say(i, 'data');
    }
    case 'Kerberos': {
      const m = KRB[i.split(' ')[0]];
      return m ? say(`${m[0]}${/RC4/.test(i) ? ', with the weak cipher RC4' : ''}`, m[1]) : say(i, 'data');
    }
    case 'MQTT': {
      const kind = i.split(' ')[0];
      if (kind === 'PUBLISH') return say(`Publishes ${after(i, 'topic') || 'a message'} (MQTT)`, 'data');
      if (kind === 'SUBSCRIBE') return say(`Wants news about ${after(i, 'filter') || 'a topic'} (MQTT)`, 'ask');
      if (kind === 'CONNECT') return say('Signs in to the message server (MQTT)', 'open');
      return kind === 'DISCONNECT' ? say('Signs out (MQTT)', 'end') : say(i, 'data');
    }
    case 'Modbus': {
      const m = /\((.+?)\)/.exec(i);
      return m && m[1] !== 'Unknown' ? say(`${m[1]} (Modbus, machine control)`, /^Write|^Mask/.test(m[1]) ? 'clear' : 'data') : say(i, 'data');
    }
    case 'FTP':
      return /^PASS /i.test(i) ? say('Sends a password, not encrypted (FTP)', 'clear') : say(`Says "${i}", not encrypted (FTP)`, 'clear');
    case 'SMTP':
    case 'POP3':
    case 'IMAP':
      return say(`Says "${i}" (mail)`, 'clear');
    case 'RDP':
      return say('Sends remote desktop data (RDP)', 'data');
    case 'VNC':
      return say('Sends remote desktop data (VNC)', 'data');
    case 'STUN':
      return i.includes('Request') ? say('Asks for its public address, often for a call', 'ask') : say('Tells it its public address', 'answer');
    case 'TCP': {
      const f = p.flags || (/\[([^\]]*)\]/.exec(i)?.[1] ?? ''), len = Number(/ Len=(\d+)/.exec(i)?.[1] ?? NaN), has = (x: string) => f.includes(x);
      if (Number.isNaN(len)) return say(i, 'data');   /* only the counters of a connection, no packet */
      if (has('RST')) return say('Refuses or breaks off the connection', 'end');
      if (has('SYN')) return has('ACK') ? say(`Accepts the connection on ${port(p.src_port)}`, 'answer') : say(`Tries to connect to ${port(p.dst_port)}`, 'open');
      if (has('FIN')) return say('Ends the connection', 'end');
      return len ? say(`Sends ${bytes(len)} to ${port(p.dst_port)}`, 'data') : say('Confirms what arrived', 'answer');
    }
    case 'UDP': {
      const len = / Len=(\d+)/.exec(i);
      return len ? say(`Sends ${bytes(Number(len[1]))} to ${port(p.dst_port)}`, 'data') : say(i, 'data');
    }
    case 'DATA': {
      const text = /^Raw data: "(.*)"$/.exec(i)?.[1].trim();
      return say(text ? `Sends "${text}", not encrypted` : `Sends data to ${port(p.dst_port)}`, text ? 'clear' : 'data');
    }
    default:
      return say(i, 'data');
  }
}

export interface Row {
  /** the packet the row stands for, the first one */
  p: SiphonPacketSummary;
  all: SiphonPacketSummary[];
  size: number;
  said: Plain | null;
}

const NEAR = 10, SOON = 3;

/**
 * The same thing said again right after is one row: ten times "sends encrypted data" is one
 * event, and so are the many ports a scan tries.
 */
export function rowsOf(packets: SiphonPacketSummary[], easy: boolean, name: (ip: string) => string): Row[] {
  if (!easy) return packets.map((p) => ({ p, all: [p], size: p.length, said: null }));
  const rows: Row[] = [], keys: string[] = [];
  for (const p of packets) {
    const said = plain(p, name), knock = said.deed === 'open' && p.protocol === 'TCP', sized = said.deed === 'data' && (p.protocol === 'TCP' || p.protocol === 'UDP');
    const key = `${p.src_ip} ${p.dst_ip} ${p.protocol} ${knock ? 'knock' : sized ? `${p.src_port} ${p.dst_port}` : said.text}`;
    let at = -1;
    for (let i = rows.length - 1; i >= Math.max(0, rows.length - NEAR); i--)
      if (keys[i] === key && p.ts - rows[i].all[rows[i].all.length - 1].ts <= SOON) {
        at = i;
        break;
      }
    if (at < 0) {
      rows.push({ p, all: [p], size: p.length, said });
      keys.push(key);
      continue;
    }
    const r = rows[at];
    r.all.push(p);
    r.size += p.length;
    if (knock) {
      const ports = [...new Set(r.all.map((x) => x.dst_port))];
      r.said = { text: ports.length > 1 ? `Tries ${ports.length} ports: ${ports.slice(0, 6).join(', ')}${ports.length > 6 ? ' and more' : ''}` : said.text, deed: 'open' };
    } else if (sized) r.said = { text: `Sends ${bytes(r.all.reduce((n, x) => n + Number(/ Len=(\d+)/.exec(x.info)?.[1] ?? 0), 0))} to ${port(p.dst_port)}`, deed: 'data' };
  }
  return rows;
}

/** Protocols whose content anybody on the way can read, and those where nobody can. */
export const CLEAR = new Set(['HTTP', 'FTP', 'SMTP', 'POP3', 'IMAP', 'DNS', 'mDNS', 'LLMNR', 'SNMP', 'SYSLOG', 'TFTP', 'SSDP', 'MQTT', 'Modbus', 'SMB1', 'NetBIOS', 'DATA', 'DHCP']);
export const LOCKED = new Set(['TLS', 'QUIC', 'SSH']);

/** What the fields of an opened packet mean. */
export const TERM: Record<string, string> = {
  'Sequence Number': 'where these bytes stand in the whole conversation',
  'Acknowledgment Number': 'everything before this byte has arrived',
  Window: 'how many bytes it can take in at once',
  TTL: 'how many more routers it may pass',
  'Hop Limit': 'how many more routers it may pass',
  Identification: 'number for putting split packets together',
  'Transaction ID': 'ties the answer to its question',
  'Return Code': '0 is fine, 3 means the name does not exist',
  Questions: 'names asked for',
  Answers: 'results in this packet',
  'Header Length': 'bytes before the content',
  Checksum: 'shows whether it was damaged on the way',
  'Source Port': 'the program at the sender',
  'Destination Port': 'the program it is meant for',
  SNI: 'the site that is opened',
  JA4: 'fingerprint of the program that connects',
  Community: 'the password of SNMP, readable by anybody',
  Stratum: 'how far from an exact clock, 1 is the best',
};
export const LAYER: Record<string, string> = {
  'Ethernet II': 'Between the two network cards',
  'Internet Protocol Version 4': 'From address to address',
  'Internet Protocol Version 6': 'From address to address',
  'Transmission Control Protocol': 'The connection between the programs',
  'User Datagram Protocol': 'Between the programs, without a connection',
  'Address Resolution Protocol': 'Who has which address on the local network',
  'Internet Control Message Protocol': 'Notice about the network',
  'Internet Control Message Protocol v6': 'Notice about the network',
  'Domain Name System': 'Lookup of a name',
  'Transport Layer Security': 'Encryption',
  'QUIC (Initial)': 'Encryption',
  'Hypertext Transfer Protocol': 'Web page, not encrypted',
  'Secure Shell': 'Encrypted remote access',
  Data: 'Content',
};
