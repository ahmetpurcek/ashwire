#!/usr/bin/env python3
"""Two engines in demo mode and an OpenID provider made up here, all on 127.0.0.1:
a site reports to a centre, and people sign in with the organisation's account.
    python3 -I tests/test_sites_sso.py <ashwire binary>
"""
import base64, hashlib, http.client, http.server, json, os, shutil, signal, ssl, subprocess, sys, tempfile, threading, time
from urllib.parse import parse_qs, urlsplit

BIN = os.path.abspath(sys.argv[1])
D = tempfile.mkdtemp(prefix='ashwire-two-')
A, B, IDP = 18611, 18612, 18613
ISS = f'https://localhost:{IDP}'
failed = 0


def check(name, ok, info=''):
    global failed
    failed += not ok
    print('ok   ' if ok else 'FAIL ', name, '' if ok else info, flush=True)


NOVERIFY = ssl._create_unverified_context()


class Client:
    def __init__(self, port):
        self.port, self.cookies, self.csrf = port, {}, ''

    def __call__(self, method, path, body=None, headers=None):
        c = http.client.HTTPSConnection('127.0.0.1', self.port, context=NOVERIFY, timeout=30)
        h = {'Cookie': '; '.join(f'{k}={v}' for k, v in self.cookies.items()), 'X-Ashwire-CSRF': self.csrf, **(headers or {})}
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        text = r.read().decode()
        for k, v in r.getheaders():
            if k.lower() == 'set-cookie':
                n, val = v.split(';')[0].split('=', 1)
                self.cookies.pop(n, None) if not val else self.cookies.update({n: val})
        self.location = r.getheader('Location')
        try:
            return r.status, json.loads(text)
        except ValueError:
            return r.status, text

    def login(self):
        st, r = self('POST', '/api/auth/login', {'username': 'admin', 'password': 'ashwire-demo'})
        assert st == 200, r
        self.csrf = r['csrf_token']
        return self


def start(name, port):
    log = open(f'{D}/{name}.log', 'a')
    p = subprocess.Popen([BIN, '--demo', '--bind', '127.0.0.1', '--port', str(port), '--config-dir', f'{D}/{name}/c',
                          '--data-dir', f'{D}/{name}/d'], stdout=log, stderr=log, env={**os.environ, 'SSL_CERT_FILE': f'{D}/idp.pem'})
    for _ in range(100):
        try:
            Client(port)('GET', '/api/auth/me')
            return p
        except OSError:
            time.sleep(.1)
    raise SystemExit(open(f'{D}/{name}.log').read())


def until(f, sec=10):
    end = time.time() + sec
    while time.time() < end:
        if f():
            return True
        time.sleep(.2)
    return False


# ---------------------------------------------------------------- the provider
idp = {'claims': {}, 'codes': {}, 'seen': [], 'issuer': ISS, 'methods': ['client_secret_basic']}
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()


class Provider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, st, obj):
        # chunked, as real providers do
        data = json.dumps(obj).encode()
        self.send_response(st)
        self.send_header('Transfer-Encoding', 'chunked')
        self.end_headers()
        for i in range(0, len(data), 50):
            part = data[i:i + 50]
            self.wfile.write(b'%x\r\n%s\r\n' % (len(part), part))
        self.wfile.write(b'0\r\n\r\n')

    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        self.close_connection = True
        if self.path == '/.well-known/openid-configuration':
            return self.reply(200, {'issuer': idp['issuer'], 'authorization_endpoint': ISS + '/auth', 'token_endpoint': ISS + '/token',
                                    'token_endpoint_auth_methods_supported': idp['methods']})
        self.reply(404, {})

    def do_POST(self):
        self.close_connection = True
        q = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode()).items()}
        idp['seen'].append((q, self.headers.get('Authorization')))
        want = idp['codes'].pop(q.get('code'), None)
        if not want or b64(hashlib.sha256(q['code_verifier'].encode()).digest()) != want['code_challenge'] or q['redirect_uri'] != want['redirect_uri']:
            return self.reply(400, {'error': 'invalid_grant'})
        claims = {'iss': ISS, 'aud': want['client_id'], 'nonce': want['nonce'], 'exp': int(time.time()) + 300, 'iat': int(time.time()),
                  'sub': 'person-1', 'email': 'Dilek@Example.org', 'email_verified': True, **idp['claims']}
        claims = {k: v for k, v in claims.items() if v is not None}
        self.reply(200, {'token_type': 'Bearer', 'access_token': 'x', 'id_token': f"{b64(b'{}')}.{b64(json.dumps(claims).encode())}.{b64(b'sig')}"})


def sign_in(c, claims=None, meddle=None):
    """Goes through the provider like a browser. Returns where the console sends the person."""
    idp['claims'] = claims or {}
    c('GET', '/api/auth/sso/start')
    if not c.location:
        return 'no redirect'
    q = {k: v[0] for k, v in parse_qs(urlsplit(c.location).query).items()}
    sign_in.query = q
    code = os.urandom(8).hex()
    idp['codes'][code] = q
    back = urlsplit(q['redirect_uri']).path + f"?code={code}&state={q['state']}"
    if meddle:
        back = meddle(back, c)
    sign_in.back = back
    st, page = c('GET', back)
    return page.split('url=')[1].split('"')[0]


procs = []
try:
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj',
                    '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', f'{D}/idp.key', '-out', f'{D}/idp.pem'],
                   check=True, capture_output=True)
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', IDP), Provider)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(f'{D}/idp.pem', f'{D}/idp.key')
    srv.socket = tls.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    procs = [start('centre', A), start('branch', B)]
    a, b = Client(A).login(), Client(B).login()

    # ------------------------------------------------------------ sites
    st, r = a('POST', '/api/sites', {'name': 'Dorm "North" <b>'})
    token, pin = r['token'], r['key_pin']
    check('the centre makes a join code', st == 200 and len(token) == 64 and pin.startswith('sha256//'), r)
    check('a name counts once', a('POST', '/api/sites', {'name': 'Dorm "North" <b>'})[0] == 400)
    check('a site needs a name', a('POST', '/api/sites', {'name': ''})[0] == 400 and a('POST', '/api/sites', {})[0] == 400)
    check('new sites wait for the first report', a('GET', '/api/sites')[1]['sites'][0]['state'] == 'waiting')
    code = f'https://127.0.0.1:{A}/site/{token}/{pin}'
    for bad in ('', 'hello', code[:-1], code.replace('https', 'http'), code.replace(token, token[:-1] + 'G')):
        check(f'refused as a join code: {bad[:22]!r}', b('PUT', '/api/sites/centre', {'code': bad})[0] == 400)
    check('the join code is accepted', b('PUT', '/api/sites/centre', {'code': f' {code}\n'})[0] == 200)
    site = lambda: a('GET', '/api/sites')[1]['sites'][0]
    check('the site reports at once', until(lambda: site()['state'] == 'ok'), site())
    rep, own = site()['report'], b('GET', '/api/warden/alerts?sort=urgency')[1]
    check('the centre shows the numbers of the site', rep['critical'] == own['open']['critical'] and rep['high'] == own['open']['high'] and rep['devices'] == 12, rep)
    check('the most urgent alert comes first', rep['alerts'][0]['seq'] == own['alerts'][0]['seq'] and len(rep['alerts']) == own['open']['total'], rep['alerts'][:1])
    check('no secrets in the answer', token not in json.dumps(a('GET', '/api/sites')[1]) and token not in json.dumps(b('GET', '/api/sites')[1]))
    check('a site in trouble is counted', until(lambda: (a('DELETE', '/api/sites?id=99999'), a('GET', '/api/system/status')[1]['sites_attention'])[1] == 1))
    x = Client(A)
    hdr = lambda t: {'X-Ashwire-Site': t}
    check('reports need the right token', x('POST', '/api/sites/report', {}, hdr('0' * 64))[0] == 401 and x('POST', '/api/sites/report', {})[0] == 401)
    check('a report must be JSON of a sensible size', x('POST', '/api/sites/report', [1], hdr(token))[0] == 400
          and x('POST', '/api/sites/report', {'x': 'y' * 70000}, hdr(token))[0] == 400)
    check('the token opens nothing else', x('GET', '/api/sites', None, hdr(token))[0] == 401 and x('GET', '/api/devices', None, hdr(token))[0] == 401)
    wrong = 'sha256//' + base64.b64encode(b'x' * 32).decode()
    b('PUT', '/api/sites/centre', {'code': f'https://127.0.0.1:{A}/site/{token}/{wrong}'})
    problem = lambda: b('GET', '/api/sites')[1]['centre'].get('problem', '')
    check('another server in its place gets no report', until(lambda: 'another key' in problem()), problem())
    b('PUT', '/api/sites/centre', {'code': f'https://127.0.0.1:1/site/{token}/{pin}'})
    check('an unreachable centre is explained', until(lambda: 'cannot be reached' in problem()), problem())
    b('PUT', '/api/sites/centre', {'code': code})
    check('and it works again', until(lambda: b('GET', '/api/sites')[1]['centre']['last_ok'] > 0 and not problem()), problem())
    check('removing the site', a('DELETE', f"/api/sites?id={site()['id']}")[0] == 200 and a('GET', '/api/sites')[1]['sites'] == [])
    b('PUT', '/api/sites/centre', {'code': code})
    check('the site learns that it was removed', until(lambda: 'does not know' in problem()), problem())
    check('leaving', b('DELETE', '/api/sites/centre')[0] == 200 and b('GET', '/api/sites')[1]['centre'] == {'joined': False})

    # ------------------------------------------------------------ single sign-on
    me = Client(A)
    check('without setup there is no button', me('GET', '/api/auth/me')[1]['sso_name'] == '' and sign_in(me) == 'no redirect')
    conf = {'issuer': ISS, 'client_id': 'ash & wire', 'client_secret': 's3cr:et/+', 'name': 'Example Org', 'base_url': f'https://127.0.0.1:{A}/'}
    for key, val in (('issuer', f'https://localhost:{IDP}/nothing'), ('issuer', f'http://localhost:{IDP}'), ('client_id', ''), ('base_url', 'https://x/y'),
                     ('issuer', f'https://127.0.0.1:{IDP}')):
        check(f'refused: {key} = {val!r}', a('PUT', '/api/sso', {**conf, key: val})[0] == 400)
    idp['issuer'] = 'https://evil.example'
    st, r = a('PUT', '/api/sso', conf)
    check('a provider with another name is refused', st == 400 and 'evil.example' in r['error'], r)
    idp['issuer'] = ISS
    check('setting up', a('PUT', '/api/sso', conf)[0] == 200)
    r = a('GET', '/api/sso')[1]
    check('the secret is never shown', r['secret_set'] is True and 's3cr' not in json.dumps(r), r)
    check('the button has the name', me('GET', '/api/auth/me')[1]['sso_name'] == 'Example Org')

    check('somebody nobody added stays out', sign_in(me) == '/#sso=unknown' and 'ashwire_sid' not in me.cookies)
    q = sign_in.query
    check('the request has PKCE, state and nonce', q['code_challenge_method'] == 'S256' and len(q['code_challenge']) == 43 and len(q['state']) == 64
          and len(q['nonce']) == 64 and q['scope'].split()[0] == 'openid' and q['client_id'] == 'ash & wire', q)
    check('the secret goes in the header', base64.b64decode(idp['seen'][-1][1].split()[1]) == b'ash%20%26%20wire:s3cr%3Aet%2F%2B', idp['seen'][-1])
    for bad in ('dilek', 'a@b', 'x y@example.org', '@example.org', 'a@b@example.org'):
        check(f'refused as an address: {bad!r}', a('POST', '/api/users', {'username': bad, 'role': 'analyst', 'sso': True})[0] == 400)
    check('adding a person', a('POST', '/api/users', {'username': 'dilek@Example.org', 'role': 'analyst', 'sso': True})[0] == 200)
    check('the person signs in', sign_in(me) == '/' and me('GET', '/api/auth/me')[1]['username'] == 'dilek@example.org')
    r = me('GET', '/api/auth/me')[1]
    check('with the given role', r['role'] == 'analyst' and r['sso'] is True and me('GET', '/api/users')[0] == 403, r)
    st, page = me('GET', sign_in.back)
    check('the same answer does not work twice', '#sso=again' in page)
    check('no password fits', Client(A)('POST', '/api/auth/login', {'username': 'dilek@example.org', 'password': '!'})[0] == 401)
    check('no password can be set', a('PATCH', '/api/users', {'username': 'dilek@example.org', 'password': 'a long new sentence'})[0] == 400)
    a('POST', '/api/users', {'username': 'local.person', 'password': 'a long new sentence', 'role': 'admin'})

    n = lambda **kw: sign_in(Client(A), kw)
    check('the same address with another account stays out', n(sub='person-2') == '/#sso=unknown')
    check('a local user cannot be taken over', n(email='local.person') == '/#sso=unknown' and n(email='admin') == '/#sso=unknown')
    check('the name also comes from preferred_username', n(email=None, preferred_username='dilek@example.org') == '/')
    check('several audiences with the right party', n(aud=['other', 'ash & wire'], azp='ash & wire') == '/')
    for name, kw in {'another provider': {'iss': 'https://evil.example'}, 'another application': {'aud': 'other'}, 'several audiences, no party': {'aud': ['other', 'ash & wire']},
                     'another party': {'azp': 'other'}, 'expired': {'exp': int(time.time()) - 120}, 'no expiry': {'exp': None}, 'another nonce': {'nonce': 'x'},
                     'no nonce': {'nonce': None}, 'no sub': {'sub': None}, 'unverified address': {'email_verified': False}, 'no address': {'email': None},
                     'overlong address': {'email': 'd' * 300}}.items():
        check(f'token refused: {name}', n(**kw) == '/#sso=failed')
    check('an answer without the cookie of this browser', sign_in(Client(A), None, lambda p, c: (c.cookies.clear(), p)[1]) == '/#sso=again')
    check('an answer with another state', sign_in(Client(A), None, lambda p, c: p[:-1] + ('0' if p[-1] != '0' else '1')) == '/#sso=again')
    check('a wrong code', sign_in(Client(A), None, lambda p, c: p.replace('code=', 'code=0')) == '/#sso=failed')
    check('cancelled at the provider', sign_in(Client(A), None, lambda p, c: p.replace('code=', 'error=access_denied&x=')) == '/#sso=cancelled')
    log = json.dumps(a('GET', '/api/audit-log?limit=200')[1])
    check('the audit log says why', 'auth.sso_failed' in log and 'auth.sso_unknown' in log and 's3cr' not in log)
    idp['methods'] = ['client_secret_post']
    check('empty secret keeps the old one', a('PUT', '/api/sso', {**conf, 'client_secret': ''})[0] == 200 and n() == '/')
    check('the secret goes in the form where the provider wants it', idp['seen'][-1][0].get('client_secret') == 's3cr:et/+' and not idp['seen'][-1][1])
    a('DELETE', '/api/users?username=local.person')
    a('PATCH', '/api/users', {'username': 'dilek@example.org', 'role': 'admin'})
    check('sign in again after a new role', me('GET', '/api/devices')[0] == 401 and sign_in(me) == '/')
    me.csrf = me('GET', '/api/auth/me')[1]['csrf_token']
    check('the last administrator with a password stays', me('DELETE', '/api/users?username=admin')[0] != 200
          and me('PATCH', '/api/users', {'username': 'admin', 'role': 'analyst'})[0] != 200 and Client(A).login().csrf != '')
    a('DELETE', '/api/users?username=dilek%40example.org')
    check('a deleted person is out at once', me('GET', '/api/devices')[0] == 401 and n() == '/#sso=unknown')
    check('switching off', a('PUT', '/api/sso', {'issuer': ''})[0] == 200 and a('GET', '/api/sso')[1]['secret_set'] is False and n() == 'no redirect')
finally:
    for p in procs:
        p.send_signal(signal.SIGINT)
    for p, name in zip(procs, ('centre', 'branch')):
        clean = p.wait(20) == 0
        check('the engine stops cleanly', clean, p.returncode)
        if not clean:
            print(open(f'{D}/{name}.log', errors='replace').read()[-9000:])
    shutil.rmtree(D, ignore_errors=True)
print(f'{failed} failed' if failed else 'all passed')
sys.exit(1 if failed else 0)
