#!/usr/bin/env python3
"""A switch for test_switches.c, as snmpd's pass_persist program or as an HTTPS server.

  switch_sim.py snmp <state file>
  switch_sim.py https <aruba_cx|mikrotik|unifi> <port> <cert> <key> <state file>

Port 5: the device 02:..:05. Port 6: three devices. Port 7: two. Port 8: a switch (LLDP) with the
device 02:..:08. Port 9: a bundle with 02:..:09. Port 10: the router 02:..:fe. The state file holds
the closed ports (or MAC addresses), one on each line.
"""
import json, ssl, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

FDB = {(1, 0x05): 5, (1, 0x61): 6, (1, 0x62): 6, (1, 0x63): 6, (1, 0x64): 6, (1, 0x71): 7, (1, 0x72): 7,
       (1, 0x08): 8, (1, 0x09): 9, (1, 0xfe): 10, (20, 0x05): 5}
STATE = sys.argv[-1]


def closed():
    try:
        return set(open(STATE).read().split())
    except OSError:
        return set()


def change(what, close):
    now = closed()
    (now.add if close else now.discard)(what)
    with open(STATE, 'w') as f:
        f.write('\n'.join(sorted(now)))


def tree():
    """The bridge port has the number of the port, the interface 100 more."""
    t = {}
    for (vlan, mac), port in FDB.items():
        t[(1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 2, vlan, 2, 0, 0, 0, 0, mac)] = ('integer', port)
    down = closed()
    for p in range(1, 11):
        i = 100 + p
        t[(1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2, p)] = ('integer', i)
        t[(1, 3, 6, 1, 2, 1, 2, 2, 1, 2, i)] = ('string', f'GigabitEthernet1/0/{p}')
        t[(1, 3, 6, 1, 2, 1, 2, 2, 1, 3, i)] = ('integer', 161 if p == 9 else 6)
        t[(1, 3, 6, 1, 2, 1, 2, 2, 1, 7, i)] = ('integer', 2 if str(i) in down else 1)
        t[(1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1, i)] = ('string', f'Gi1/0/{p}')
        t[(1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18, i)] = ('string', f'Room {p}')
        t[(1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 3, p)] = ('string', f'Gi1/0/{p}')
    t[(1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 12, 0, 8, 1)] = ('octet', '28 00')    # bridge and router
    t[(1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 12, 0, 5, 2)] = ('octet', '04 00')    # a telephone
    return t


def snmp():
    def line():
        return sys.stdin.readline().strip()

    def say(*a):
        print(*a, sep='\n', flush=True)

    while (cmd := line()) or cmd is None:
        if cmd == 'PING':
            say('PONG')
            continue
        oid = tuple(int(x) for x in line().strip('.').split('.'))
        t = tree()
        if cmd == 'set':
            value = line().split(' ', 1)
            if oid[:10] != (1, 3, 6, 1, 2, 1, 2, 2, 1, 7) or oid not in t:
                say('not-writable')
            elif value[1] not in '12':
                say('wrong-value')
            else:
                change(str(oid[-1]), value[1] == '2')
                say('DONE')
            continue
        if cmd == 'getnext':
            oid = min((o for o in t if o > oid), default=None)
        if oid not in t:
            say('NONE')
        else:
            say('.' + '.'.join(map(str, oid)), *t[oid])


def https(kind, port, cert, key):
    names = {p: f'1/1/{p}' if kind == 'aruba_cx' else f'ether{p}' for p in range(1, 11)}
    names[9] = 'lag9' if kind == 'aruba_cx' else 'bond9'

    class Switch(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.0'

        def log_message(self, *a):
            pass

        def body(self):
            return self.rfile.read(int(self.headers.get('Content-Length', 0))).decode()

        def answer(self, code, data=None, heads=()):
            out = json.dumps(data).encode() if data is not None else b''
            self.send_response(code)
            for h in heads:
                self.send_header(*h)
            self.send_header('Content-Length', str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def allowed(self, method):
            if kind == 'mikrotik':
                import base64
                return self.headers.get('Authorization') == 'Basic ' + base64.b64encode(b'ash:p%ss wort+1').decode()
            ok = 'sid=42' in self.headers.get('Cookie', '')
            return ok and (method == 'GET' or self.headers.get('X-Csrf-Token') == 'tok-7')

        def do_any(self):
            m, path, body = self.command, self.path, self.body()
            login = {'aruba_cx': '/rest/v10.04/login', 'unifi': '/api/auth/login'}.get(kind)
            if m == 'POST' and path == login:
                if kind == 'aruba_cx':
                    q = urllib.parse.parse_qs(body)
                    ok = q.get('username') == ['ash'] and q.get('password') == ['p%ss wort+1'] and self.headers.get('x-use-csrf-token') == 'true'
                else:
                    ok = json.loads(body) == {'username': 'ash', 'password': 'p%ss wort+1'}
                return self.answer(200, {}, [('Set-Cookie', 'sid=42; Path=/; HttpOnly'), ('Set-Cookie', 'x=1; Path=/'), ('X-Csrf-Token', 'tok-7')]) if ok else self.answer(401)
            if not self.allowed(m):
                return self.answer(401)
            getattr(self, kind)(m, path, body)

        do_GET = do_POST = do_PATCH = do_any

        def aruba_cx(self, m, path, body):
            base = '/rest/v10.04/system'
            if path == '/rest/v10.04/logout':
                return self.answer(200)
            if path == base + '/vlans/%2A/macs?depth=2':
                out = {}
                for (vlan, mac), p in FDB.items():
                    a = f'02:00:00:00:00:{mac:02x}'
                    out.setdefault(str(vlan), {})[f'dynamic,{a}'] = {'from': 'dynamic', 'mac_addr': a, 'port': {names[p]: f'{base}/interfaces/{urllib.parse.quote_plus(names[p])}'}}
                return self.answer(200, out)
            if path.startswith(base + '?'):
                return self.answer(200, {'platform_name': '6300', 'software_version': 'FL.10.13.1000'})
            part = path[len(base + '/interfaces/'):].split('/')
            name = urllib.parse.unquote(part[0])
            if name not in names.values():
                return self.answer(404)
            if len(part) > 1:
                return self.answer(200, {'a,1': {'neighbor_info': {'chassis_capability_enabled': 'Bridge, Router'}}} if name == names[8] else {})
            if m == 'PATCH':
                change(name, json.loads(body)['user_config']['admin'] == 'down')
                return self.answer(204)
            self.answer(200, {'name': name, 'user_config': {'admin': 'down' if name in closed() else 'up'}})

        def mikrotik(self, m, path, body):
            if path == '/rest/interface/bridge/host':
                return self.answer(200, [{'.id': '*1', 'mac-address': f'02:00:00:00:00:{mac:02X}', 'on-interface': names[p], 'local': 'false'} for (v, mac), p in FDB.items()]
                                   + [{'.id': '*ff', 'mac-address': '02:00:00:00:AA:05', 'on-interface': 'ether5', 'local': 'true'}])
            if path == '/rest/ip/neighbor':
                return self.answer(200, [{'interface': 'ether8,bridge', 'system-caps-enabled': 'bridge,router'}, {'interface': 'ether50', 'system-caps-enabled': 'bridge'}])
            if path == '/rest/system/resource':
                return self.answer(200, {'board-name': 'CRS326-24G-2S+', 'version': '7.16'})
            rows = [{'.id': f'*{p:X}', 'name': n, 'disabled': 'true' if n in closed() else 'false'} for p, n in names.items() if p != 9]
            if path == '/rest/interface/ethernet':
                return self.answer(200, rows)
            row = next((r for r in rows if path == '/rest/interface/ethernet/' + r['.id']), None)
            if not row:
                return self.answer(404)
            if m == 'PATCH':
                row['disabled'] = json.loads(body)['disabled']
                change(row['name'], row['disabled'] == 'true')
            self.answer(200, row)

        def unifi(self, m, path, body):
            base = '/proxy/network/api/s/default'
            if path == base + '/stat/sta':
                return self.answer(200, {'data': [{'mac': '02:00:00:00:00:05', 'is_wired': True, 'sw_port': 5}, {'mac': '02:00:00:00:00:61', 'is_wired': False, 'essid': 'Office'},
                                                  {'mac': '02:00:00:00:00:fe', 'is_wired': True, 'sw_port': 10}]})
            if m == 'POST' and path == base + '/cmd/stamgr':
                q = json.loads(body)
                change(q['mac'], q['cmd'] == 'block-sta')
                return self.answer(200, {'meta': {'rc': 'ok'}})
            self.answer(404)

    s = HTTPServer(('127.0.0.1', port), Switch)
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(cert, key)
    s.socket = c.wrap_socket(s.socket, server_side=True)
    s.serve_forever()


if sys.argv[1] == 'snmp':
    snmp()
else:
    https(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5])
