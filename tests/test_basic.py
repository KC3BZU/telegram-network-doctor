"""Offline tests: no Telegram or Anthropic calls; Pi-hole is a local fake HTTP server."""
import datetime
import importlib
import ipaddress
import json
import logging
import os
import re
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))

import services  # noqa: E402
import tools  # noqa: E402
import watch  # noqa: E402


# ---------------------------------------------------------------- domains

@pytest.mark.parametrize('raw,clean', [
    ('Example.COM.', 'example.com'), ('https://a.example.com/path?q=1', 'a.example.com'),
    ('http://b.example.com:8080/', 'b.example.com'), ('_dns.resolver.arpa', '_dns.resolver.arpa'),
])
def test_clean_domain(raw, clean):
    assert tools.clean_domain(raw) == clean


@pytest.mark.parametrize('bad', ['', 'not a domain', 'a..b', 'x' * 300, 'exa$mple.com'])
def test_clean_domain_rejects(bad):
    with pytest.raises(tools.ToolError):
        tools.clean_domain(bad)


def test_wildcard_rules():
    assert tools.clean_domain('*.example.com') == 'example.com'
    with pytest.raises(tools.ToolError):
        tools.clean_domain('*.com')
    assert tools.wild_regex('my-site.example.com') == r'(\.|^)my-site\.example\.com$'


def test_api_base_and_server():
    assert tools._api_base('pihole') == 'http://pihole/api'
    assert tools._api_base('http://192.0.2.1:8080/') == 'http://192.0.2.1:8080/api'
    assert tools._api_base('https://pi.example.com/api') == 'https://pi.example.com/api'
    assert tools._server('192.0.2.1') == ('192.0.2.1', 53)
    assert tools._server('192.0.2.1:5353') == ('192.0.2.1', 5353)
    assert tools._server('[2001:db8::1]:53') == ('2001:db8::1', 53)
    assert tools._server('') is None


def test_group_queries():
    rows = [{'domain': 'ads.example.com', 'status': 'GRAVITY', 'client': 'phone', 'time': '2026-01-01 10:00:00', 'cname': None},
            {'domain': 'ads.example.com', 'status': 'GRAVITY', 'client': 'tv', 'time': '2026-01-01 10:05:00', 'cname': None},
            {'domain': 'cdn.example.com', 'status': 'GRAVITY', 'client': 'phone', 'time': '2026-01-01 10:01:00', 'cname': None}]
    g = tools.group_queries(rows)
    assert g[0]['domain'] == 'ads.example.com' and g[0]['count'] == 2
    assert g[0]['clients'] == ['phone', 'tv'] and g[0]['last_seen'] == '2026-01-01 10:05:00'


# ---------------------------------------------------------------- Pi-hole client

class FakePiHole(BaseHTTPRequestHandler):
    password = 'app-pass'
    sessions = set()
    logins = 0
    allow = []    # allow entries, as Pi-hole v6 returns them
    writes = 0
    groups = [{'id': 0, 'name': 'Default'}, {'id': 2, 'name': 'Kids'}]
    seen = []                              # (method, path, headers) of every request
    queries = []                           # query log rows, as /api/queries returns them, plus 'id'

    def log_message(self, *a):
        pass

    def _send(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _domain_path(self):
        parts = self.path.split('?')[0].split('/')  # ['', 'api', 'domains', 'allow', kind, name?]
        if self.headers.get('X-FTL-SID') in self.sessions and parts[2:4] == ['domains', 'allow']:
            return parts[4], urllib.parse.unquote(parts[5]) if len(parts) > 5 else None
        return None, None

    def do_DELETE(self):
        kind, name = self._domain_path()
        if not kind:
            return self._send(401, {})
        type(self).writes += 1
        type(self).allow = [e for e in self.allow if (e['kind'], e['domain']) != (kind, name)]
        self.send_response(204)
        self.end_headers()

    def do_POST(self):
        self.seen.append(('POST', self.path, dict(self.headers)))
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        kind, _ = self._domain_path()
        if kind:
            type(self).writes += 1
            e = {'domain': body['domain'], 'kind': kind, 'type': 'allow', 'comment': body.get('comment'),
                 'groups': body.get('groups', [0]), 'enabled': body.get('enabled', True)}
            self.allow.append(e)
            return self._send(201, {'domains': [e], 'processed': {'errors': [], 'success': [{'item': e['domain']}]}})
        if self.path == '/api/auth':
            type(self).logins += 1
            if body.get('password') != self.password:
                return self._send(401, {'session': {'valid': False, 'message': 'password incorrect'}})
            sid = f'sid{self.logins}'
            self.sessions.add(sid)
            return self._send(200, {'session': {'valid': True, 'sid': sid, 'validity': 1800}})
        self._send(404, {})

    def do_GET(self):
        self.seen.append(('GET', self.path, dict(self.headers)))
        if self.headers.get('X-FTL-SID') not in self.sessions:
            return self._send(401, {'error': {'key': 'unauthorized'}})
        if self.path.startswith('/api/dns/blocking'):
            return self._send(200, {'blocking': 'enabled', 'timer': None})
        if self.path.startswith('/api/stats/summary'):
            return self._send(200, {'queries': {'total': 100, 'blocked': 7, 'percent_blocked': 7.0},
                                    'gravity': {'domains_being_blocked': 1234, 'last_update': 0},
                                    'clients': {'active': 3}})
        kind, _ = self._domain_path()
        if kind:
            return self._send(200, {'domains': [e for e in self.allow if e['kind'] == kind]})
        if self.path.startswith('/api/groups'):
            return self._send(200, {'groups': self.groups})
        if self.path.startswith('/api/queries'):
            return self._send(200, self._queries())
        if self.path.startswith('/api/search/'):
            return self._send(200, {'search': {'domains': [], 'gravity': [
                {'type': 'block', 'domain': self.path.split('?')[0].rsplit('/', 1)[1], 'enabled': True,
                 'address': 'https://lists.example.net/ads.txt', 'comment': 'ads'}]}})
        self._send(404, {})

    def _queries(self):
        """The parts of Pi-hole v6 /api/queries that tools.recent_queries uses."""
        import fnmatch
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
        top = max((x['id'] for x in self.queries), default=0)
        cursor = int(q['cursor']) if 'cursor' in q else top
        rows = [x for x in self.queries if x['id'] <= cursor]
        if 'from' in q:
            rows = [x for x in rows if x['time'] >= float(q['from'])]
        if 'until' in q:
            rows = [x for x in rows if x['time'] < float(q['until'])]
        if 'domain' in q:
            rows = [x for x in rows if fnmatch.fnmatch(x['domain'], q['domain'])]
        if 'client_ip' in q:
            rows = [x for x in rows if x['client']['ip'] == q['client_ip']]
        if q.get('upstream') == 'blocklist':
            rows = [x for x in rows if x['status'] in tools.BLOCKED_STATUSES]
        rows.sort(key=lambda x: x['id'], reverse=True)
        start, length = int(q.get('start', 0)), int(q.get('length', 100))
        return {'queries': rows[start:start + length], 'cursor': cursor,
                'recordsTotal': len(self.queries), 'recordsFiltered': len(rows)}


@pytest.fixture
def fake_pihole():
    FakePiHole.sessions, FakePiHole.logins, FakePiHole.allow, FakePiHole.writes = set(), 0, [], 0
    FakePiHole.seen, FakePiHole.queries = [], []
    srv = HTTPServer(('127.0.0.1', 0), FakePiHole)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f'http://127.0.0.1:{srv.server_port}/api'
    srv.shutdown()


def test_pihole_login_and_relogin(fake_pihole):
    c = tools.PiHole(fake_pihole, 'app-pass')
    assert c.call('GET', '/dns/blocking')['blocking'] == 'enabled'
    assert FakePiHole.logins == 1
    FakePiHole.sessions.clear()            # session expired on the Pi-hole side
    assert c.call('GET', '/stats/summary')['queries']['blocked'] == 7
    assert FakePiHole.logins == 2


def test_pihole_bad_or_missing_password(fake_pihole):
    with pytest.raises(tools.ToolError, match='rejected PIHOLE_PASSWORD'):
        tools.PiHole(fake_pihole, 'wrong').call('GET', '/dns/blocking')
    with pytest.raises(tools.ToolError, match='set PIHOLE_PASSWORD'):
        tools.PiHole(fake_pihole, None).call('GET', '/dns/blocking')


@pytest.fixture
def redirector(fake_pihole):
    """A server on another port that answers everything with a redirect to the fake Pi-hole."""
    to = fake_pihole.rsplit('/api', 1)[0]
    state = {'code': 302}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(state['code'])
            self.send_header('Location', to + self.path)
            self.send_header('Content-Length', '0')
            self.end_headers()

        do_POST = do_GET

    srv = HTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f'http://127.0.0.1:{srv.server_port}/api', state
    srv.shutdown()


@pytest.mark.parametrize('code', [301, 302, 303, 307, 308])
def test_pihole_login_refuses_redirect(redirector, fake_pihole, code):
    url, state = redirector
    state['code'] = code
    with pytest.raises(tools.ToolError, match='never follow redirects') as e:
        tools.PiHole(url, 'synthetic-password').call('GET', '/dns/blocking')
    msg = str(e.value)
    assert url.rsplit('/api', 1)[0] in msg and fake_pihole in msg and str(code) in msg
    assert 'synthetic-password' not in msg
    assert FakePiHole.seen == []           # nothing, password or not, reached the other server


@pytest.mark.parametrize('code', [301, 302, 307])
def test_pihole_session_refuses_redirect(redirector, code):
    url, state = redirector
    state['code'] = code
    c = tools.PiHole(url, 'synthetic-password')
    c.sid = 'synthetic-sid'                # already logged in: the request carries X-FTL-SID
    with pytest.raises(tools.ToolError, match='set PIHOLE_URL to the final address') as e:
        c.call('GET', '/dns/blocking')
    assert 'synthetic-sid' not in str(e.value)
    assert FakePiHole.seen == []


# ---------------------------------------------------------------- services file

# ---------------------------------------------------------------- local names, website check

@pytest.mark.parametrize('name,local', [
    ('nas', True), ('printer.local', True), ('router.lan', True), ('tv.home.arpa', True),
    ('db.internal', True), ('localhost', True), ('app.corp.example', True),
    ('10.1.168.192.in-addr.arpa', True), ('1.0.0.10.in-addr.arpa.', True),
    ('168.192.in-addr.arpa', True),
    ('1.1.1.1.in-addr.arpa', False), ('example.com', False), ('lan.example.com', False),
    ('www.example.org', False)])
def test_is_local_name(monkeypatch, name, local):
    monkeypatch.setattr(tools, 'LOCAL_DOMAINS', ('corp.example',))
    assert tools.is_local_name(name) is local


def test_dns_lookup_keeps_local_names_off_the_public_resolver(monkeypatch):
    asked = []
    monkeypatch.setattr(tools, '_ask', lambda server, name, rtype: asked.append(server) or {'rcode': 'NOERROR'})
    monkeypatch.setattr(tools, 'pihole_dns', lambda: ('192.0.2.53', 53))
    monkeypatch.setattr(tools, 'lan_dns', lambda: None)
    r = tools.dns_lookup('nas.home.arpa')
    assert asked == [('192.0.2.53', 53)]
    assert 'not sent to the public resolver' in r['public resolver (unfiltered)']['result']
    asked.clear()
    tools.dns_lookup('example.com')
    assert asked == [('192.0.2.53', 53), tools._server(tools.PUBLIC_DNS)]


def test_website_check_refuses_local_names_before_any_lookup(monkeypatch):
    monkeypatch.setattr(tools, '_public_ip', lambda h: pytest.fail('public DNS was asked'))
    for url in ('http://nas.lan/admin', 'printer.local', 'https://grafana'):
        with pytest.raises(tools.ToolError, match='local name'):
            tools.http_check(url)


@pytest.fixture
def site(monkeypatch):
    """A plain-HTTP site on localhost standing in for a public one; records request lines."""
    lines = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            lines.append(self.requestline)
            self.send_response(302)
            self.send_header('Location', 'https://login.example.net/sso?session=s3cret&next=/x#frag')
            self.send_header('Set-Cookie', 'sid=abcdef; HttpOnly')
            self.send_header('Server', 'internal-build-4711')
            self.send_header('CF-RAY', '8abc-LHR')
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()

    srv = HTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    real = tools.socket.create_connection
    monkeypatch.setattr(tools, '_public_ip', lambda host: '203.0.113.7')
    monkeypatch.setattr(tools.socket, 'create_connection',
                        lambda addr, timeout=None: real(('127.0.0.1', srv.server_port), timeout=timeout))
    yield lines
    srv.shutdown()


def test_website_check_returns_diagnostic_fields_only(site):
    r = tools.http_check('http://shop.example.com/cart?token=hunter2&email=a%40b.example#top')
    assert site == ['GET /cart HTTP/1.1']
    assert r['url'] == 'http://shop.example.com:80/cart' and r['query_removed'] is True
    assert r['status'] == 302 and r['result'] == 'HTTP 302'
    assert r['redirect'] == {'scheme': 'https', 'host': 'login.example.net', 'same_host': False}
    assert r['content_type'] == 'text/html' and r['behind_cloudflare'] is True
    assert set(r['ms']) == {'dns', 'connect', 'first_response'}
    text = json.dumps(r)
    for leak in ('hunter2', 'token', 'email', 'top', 's3cret', 'sso', 'frag', 'abcdef', '4711', '8abc'):
        assert leak not in text


def test_website_check_path_stays_one_request_line(site):
    tools.http_check('http://shop.example.com/a b\r\nX-Evil: 1')  # urlsplit drops CR/LF
    assert site == ['GET /a%20bX-Evil:%201 HTTP/1.1']


def test_cert_summary():
    cert = {'issuer': ((('countryName', 'US'),), (('organizationName', "Let's Encrypt"),), (('commonName', 'R11'),)),
            'notAfter': 'Mar  1 12:00:00 2099 GMT'}
    s = tools._cert_summary(cert)
    assert s['issuer'] == "Let's Encrypt" and s['expires'] == '2099-03-01' and s['days_left'] > 0
    assert tools._cert_summary({}) == {}


def query_log(now, n, **row):
    """n rows, newest first, one second apart, ending at now; ids continue the fake log."""
    base = max((x['id'] for x in FakePiHole.queries), default=0)
    out = []
    for i in range(n):
        x = {'id': base + n - i, 'time': now - i, 'type': 'A', 'domain': 'busy.example.com',
             'status': 'FORWARDED', 'cname': None, 'reply': {'type': 'IP'},
             'client': {'ip': '192.0.2.10', 'name': 'laptop'}}
        x.update(row)
        out.append(x)
    FakePiHole.queries += out
    return out


@pytest.fixture
def query_pihole(fake_pihole, monkeypatch):
    monkeypatch.setattr(tools, '_client', tools.PiHole(fake_pihole, 'app-pass'))
    monkeypatch.setattr(tools, 'QUERY_PAGE_ROWS', 50)
    monkeypatch.setattr(tools, 'QUERY_MAX_PAGES', 10)
    monkeypatch.setattr(tools, 'device_name', lambda ip: None)
    return FakePiHole


def query_requests():
    return [dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(p).query))
            for m, p, _ in FakePiHole.seen if p.startswith('/api/queries')]


def test_recent_queries_pages_past_a_busy_first_page(query_pihole):
    now = time.time()
    # the tablet's lookups are older than 120 rows of chatter from the laptop
    query_log(now - 300, 20, domain='games.example.net', client={'ip': '192.0.2.20', 'name': 'kids-tablet'})
    query_log(now - 1, 120)
    r = tools.recent_queries(minutes=15, client='kids-tablet', only_blocked=False)
    assert r['partial'] is False and 'note' not in r
    assert r['matching_rows'] == 20 and r['groups_total'] == r['groups_returned'] == 1
    assert r['domains'][0]['domain'] == 'games.example.net' and r['domains'][0]['count'] == 20
    assert r['scan']['pages'] == 3 and r['scan']['rows_examined'] == 140
    assert r['scan']['covered_minutes'] == 15
    reqs = query_requests()
    assert [q['start'] for q in reqs] == ['0', '50', '100']
    assert 'cursor' not in reqs[0] and reqs[1]['cursor'] == reqs[2]['cursor'] == str(max(
        x['id'] for x in FakePiHole.queries))


def test_recent_queries_pushes_filters_to_pihole(query_pihole):
    now = time.time()
    query_log(now - 100, 5, domain='ads.tracker.example', status='GRAVITY')
    query_log(now - 1, 200)                               # allowed chatter, filtered by Pi-hole
    query_log(now - 1, 3, domain='ads.tracker.example', status='GRAVITY', client={'ip': '192.0.2.99'})
    r = tools.recent_queries(minutes=10, client='192.0.2.10', domain_contains='tracker')
    assert r['matching_rows'] == 5 and r['partial'] is False and r['scan']['pages'] == 1
    q = query_requests()[0]
    assert q['upstream'] == 'blocklist' and q['client_ip'] == '192.0.2.10'
    assert q['domain'] == '*tracker*' and float(q['until']) - float(q['from']) == 601  # until is exclusive


def test_recent_queries_capped_scan_reports_partial(query_pihole, monkeypatch):
    monkeypatch.setattr(tools, 'QUERY_MAX_PAGES', 2)
    now = time.time()
    query_log(now - 1, 300)                               # 300 s of traffic, 100 fit in the budget
    r = tools.recent_queries(minutes=15, only_blocked=False)
    assert r['partial'] is True and r['scan']['pages'] == 2 and r['scan']['rows_examined'] == 100
    assert r['matching_rows'] == 100 and r['groups_total'] == 1
    assert r['scan']['covered_minutes'] < 3 and 'Partial' in r['note']


def test_recent_queries_groups_returned_vs_matching(query_pihole):
    now = time.time()
    for i in range(5):
        query_log(now - 10 - i, 2, domain=f'd{i}.example.com')
    r = tools.recent_queries(minutes=5, only_blocked=False, limit=3)
    assert r['matching_rows'] == 10 and r['groups_total'] == 5 and r['groups_returned'] == 3
    assert r['partial'] is False and '3 most recent of 5' in r['note']


def test_load_services(tmp_path):
    assert services.load_services(str(tmp_path / 'missing.yaml')) is None
    f = tmp_path / 'services.yaml'
    f.write_text('proxy_ip: 192.0.2.10\nservices:\n'
                 '  - name: Media\n    url: http://192.0.2.20:8096/health\n'
                 '    proxy_url: https://media.example.com/health\n    containers: [media]\n'
                 '  - name: nas\n    what: NAS admin\n    proxy_url: https://nas.example.com/\n    proxy_ip: 192.0.2.11\n')
    c = services.load_services(str(f))
    assert list(c['services']) == ['media', 'nas']
    assert c['services']['media']['proxy_ip'] == '192.0.2.10'
    assert c['services']['nas']['proxy_ip'] == '192.0.2.11'
    assert c['services']['media']['containers'] == ['media']


@pytest.mark.parametrize('body', ['services:\n  - url: http://x/\n',
                                  'services:\n  - name: a\n    url: ftp://x/\n',
                                  'services:\n  - name: a\n'])
def test_load_services_rejects(tmp_path, body):
    f = tmp_path / 's.yaml'
    f.write_text(body)
    with pytest.raises(services.ConfigError):
        services.load_services(str(f))


def test_diagnose_stuck_proxy():
    hung = {'error': 'no response: timed out'}
    rs = [{'service': 'a', 'direct': {'up': True}, 'through_proxy': hung},
          {'service': 'b', 'direct': {'up': True}, 'through_proxy': hung}]
    assert 'diagnosis' in services.diagnose(rs)
    assert services.diagnose(rs[:1]) == {}


@pytest.fixture
def status_server():
    """Answers GET /<code> with that HTTP status; /slow never answers in time."""
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            code = int(self.path.strip('/'))
            self.send_response(code)
            if code in (301, 302):
                self.send_header('Location', 'http://127.0.0.1:1/login')
            self.send_header('Content-Length', '0')
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = HTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f'http://127.0.0.1:{srv.server_port}'
    srv.shutdown()


@pytest.mark.parametrize('code,up', [(200, True), (401, True), (403, True), (404, True),
                                     (500, False), (502, False), (503, False)])
def test_direct_and_proxy_agree_on_5xx(status_server, code, up):
    d = services._direct(f'{status_server}/{code}')
    p = services.check_url(f'{status_server}/{code}')
    assert d['up'] is up and p['up'] is up
    assert d['reachable'] and p['reachable'] and d['http'] == p['http'] == code


def test_redirect_is_up_on_proxy_path(status_server):
    p = services.check_url(f'{status_server}/302')
    assert p['up'] and p['http'] == 302 and 'redirect' in p['meaning']


def test_unreachable_is_down_not_reachable():
    d = services._direct('http://127.0.0.1:1/')
    assert d['up'] is False and d['reachable'] is False


def test_failing_app_does_not_count_as_healthy_in_diagnosis():
    hung = {'error': 'no response: timed out'}
    rs = [{'service': 'a', 'direct': {'up': False, 'reachable': True, 'http': 500}, 'through_proxy': hung},
          {'service': 'b', 'direct': {'up': False, 'reachable': True, 'http': 503}, 'through_proxy': hung}]
    assert services.diagnose(rs) == {}


def test_container_status(tmp_path, monkeypatch):
    monkeypatch.setattr(services, 'STATUS_DIR', str(tmp_path))
    assert 'error' in services.container_status()
    (tmp_path / 'ps.jsonl').write_text(
        '{"name":"web","state":"running","status":"Up 2 hours","image":"nginx","project":"site"}\n'
        '{"name":"old","state":"exited","status":"Exited (0) 3 years ago","image":"x","project":""}\n')
    (tmp_path / 'inspect.jsonl').write_text(
        '{"name":"/web","health":"healthy","restarts":1,"started":"2026-01-01T00:00:00Z","exit_code":0,"oom_killed":false}\n')
    out = services.container_status()
    assert [c['name'] for c in out['containers']] == ['web']
    assert out['containers'][0]['health'] == 'healthy'
    assert [c['name'] for c in services.container_status('old')['containers']] == ['old']


# ---------------------------------------------------------------- health watch

def test_parse_watch():
    assert watch.parse_watch('a:/x/h.json, b:/y.json') == [('a', '/x/h.json'), ('b', '/y.json')]
    assert watch.parse_watch('') == []
    with pytest.raises(ValueError):
        watch.parse_watch('nopath')


class FakeSender:
    """send(text, uids) for watch.step: records deliveries; ids in `down` fail."""
    def __init__(self, everyone=(1, 2)):
        self.everyone, self.down, self.got = list(everyone), set(), []

    def __call__(self, text, uids=None):
        res = {}
        for u in self.everyone if uids is None else [u for u in uids if u in self.everyone]:
            res[u] = u not in self.down
            if res[u]:
                self.got.append((u, text))
        return res

    def to(self, uid):
        return [t for u, t in self.got if u == uid]


def health(f, ok, ts):
    f.write_text(json.dumps({'ok': ok, 'problems': [] if ok else ['API key rejected'], 'ts': ts}))


def test_watch_alerts_once_and_on_recovery(tmp_path):
    f = tmp_path / 'health.json'
    send, st = FakeSender(), {}
    watch.step('svc', str(f), st, 60, send, now=1000)          # not set up yet: quiet
    assert send.got == [] and not st.get('bad_since')
    health(f, False, 1000)
    watch.step('svc', str(f), st, 60, send, now=1000)
    watch.step('svc', str(f), st, 60, send, now=1000 + 30 * 60)  # 30 min: not yet
    assert send.got == []
    health(f, False, 1000 + 61 * 60)
    watch.step('svc', str(f), st, 60, send, now=1000 + 61 * 60)
    watch.step('svc', str(f), st, 60, send, now=1000 + 62 * 60)  # no repeat
    assert len(send.to(1)) == len(send.to(2)) == 1 and 'API key rejected' in send.to(1)[0]
    health(f, True, 1000 + 63 * 60)
    watch.step('svc', str(f), st, 60, send, now=1000 + 63 * 60)
    watch.step('svc', str(f), st, 60, send, now=1000 + 64 * 60)
    assert len(send.to(1)) == 2 and 'healthy again' in send.to(1)[1] and len(send.to(2)) == 2
    assert 'outage' not in st and 'recovery' not in st and not st['alerted']


def bad_for_an_hour(f, st, send, t=0):
    health(f, False, t)
    watch.step('svc', str(f), st, 60, send, now=t + 1)
    health(f, False, t + 3600)
    watch.step('svc', str(f), st, 60, send, now=t + 3601)
    return t + 3601


def test_watch_all_fail_then_succeed_with_backoff(tmp_path):
    f, send, st = tmp_path / 'h.json', FakeSender(), {}
    send.down = {1, 2}
    t = bad_for_an_hour(f, st, send)
    assert send.got == [] and st['outage']['todo'] == [1, 2]
    watch.step('svc', str(f), st, 60, send, now=t + 30)     # before the 1 min backoff: no try
    assert st['outage']['tries'] == 1
    watch.step('svc', str(f), st, 60, send, now=t + 60)     # retried, still failing
    assert st['outage']['tries'] == 2 and st['outage']['next'] == t + 60 + 120
    send.down = set()
    watch.step('svc', str(f), st, 60, send, now=t + 100)    # backing off
    assert send.got == []
    watch.step('svc', str(f), st, 60, send, now=t + 180)
    watch.step('svc', str(f), st, 60, send, now=t + 999)
    assert len(send.to(1)) == len(send.to(2)) == 1 and st['outage']['todo'] == []


def test_watch_backoff_caps_and_gives_up(tmp_path, caplog):
    f, send, st = tmp_path / 'h.json', FakeSender(), {}
    send.down = {2}
    t = bad_for_an_hour(f, st, send)
    for _ in range(40):
        t = st['outage']['next']
        watch.step('svc', str(f), st, 60, send, now=t)
        if not st['outage']['todo']:
            break
        assert st['outage']['next'] - t <= 1800
    assert st['outage']['todo'] == [] and t - st['outage']['first'] > watch.GIVE_UP
    assert 'gave up' in caplog.text and send.to(2) == [] and len(send.to(1)) == 1


def test_watch_partial_failure_retries_only_the_missed(tmp_path):
    f, send, st = tmp_path / 'h.json', FakeSender(), {}
    send.down = {2}
    t = bad_for_an_hour(f, st, send)
    assert len(send.to(1)) == 1 and send.to(2) == []
    send.down = set()
    watch.step('svc', str(f), st, 60, send, now=t + 60)
    watch.step('svc', str(f), st, 60, send, now=t + 9999)
    assert len(send.to(1)) == 1 and len(send.to(2)) == 1      # no duplicate for 1
    # recovery: 1 gets it, 2 fails and is retried alone
    send.down = {2}
    health(f, True, t + 10_000)
    watch.step('svc', str(f), st, 60, send, now=t + 10_000)
    assert st['recovery']['todo'] == [2] and 'healthy again' in send.to(1)[-1]
    send.down = set()
    watch.step('svc', str(f), st, 60, send, now=t + 10_060)
    assert [len(send.to(u)) for u in (1, 2)] == [2, 2] and 'recovery' not in st


def test_watch_exception_from_sender_retries_everyone(tmp_path):
    f, st = tmp_path / 'h.json', {}
    def boom(text, uids=None):
        raise RuntimeError('network down')
    t = bad_for_an_hour(f, st, boom)
    assert st['outage']['todo'] is None and st['outage']['tries'] == 1
    send = FakeSender()
    watch.step('svc', str(f), st, 60, send, now=t + 60)
    assert len(send.to(1)) == len(send.to(2)) == 1


def test_watch_recovery_while_undelivered(tmp_path):
    f, send, st = tmp_path / 'h.json', FakeSender(), {}
    send.down = {2}
    t = bad_for_an_hour(f, st, send)
    send.down = set()
    health(f, True, t + 10)
    watch.step('svc', str(f), st, 60, send, now=t + 10)     # recovered before 2 got the alert
    assert send.to(2) == [] and 'healthy again' in send.to(1)[-1] and 'outage' not in st
    # nobody got the alert: no recovery message at all
    st, send = {}, FakeSender()
    send.down = {1, 2}
    t = bad_for_an_hour(f, st, send)
    send.down = set()
    health(f, True, t + 10)
    watch.step('svc', str(f), st, 60, send, now=t + 10)
    assert send.got == [] and 'recovery' not in st


def test_watch_state_survives_restart(tmp_path):
    f, send, st = tmp_path / 'h.json', FakeSender(), {}
    send.down = {2}
    t = bad_for_an_hour(f, st, send)
    state = json.loads(json.dumps({'svc': st}))            # saved and loaded by a new process
    send2 = FakeSender()
    watch.step('svc', str(f), state['svc'], 60, send2, now=t + 60)
    assert send2.to(1) == [] and len(send2.to(2)) == 1
    health(f, True, t + 100)
    state = json.loads(json.dumps(state))
    watch.step('svc', str(f), state['svc'], 60, send2, now=t + 100)
    assert len(send2.to(1)) == 1 and len(send2.to(2)) == 2


def test_watch_loads_old_state_format(tmp_path):
    f, send = tmp_path / 'h.json', FakeSender()
    st = {'seen': True, 'bad_since': 1000, 'alerted': True}   # 0.2 health_watch.json entry
    health(f, False, 5000)
    watch.step('svc', str(f), st, 60, send, now=5000)
    assert send.got == []                                    # already alerted: no repeat
    health(f, True, 5100)
    watch.step('svc', str(f), st, 60, send, now=5100)
    assert [len(send.to(u)) for u in (1, 2)] == [1, 1]      # recovery to every recipient
    assert st == {'seen': True, 'bad_since': None, 'alerted': False}
    st = {'seen': True, 'bad_since': None, 'alerted': False}
    watch.step('svc', str(f), st, 60, send, now=5200)
    assert len(send.got) == 2


def test_watch_stale_and_missing(tmp_path):
    f = tmp_path / 'h.json'
    f.write_text(json.dumps({'ok': True, 'ts': 0}))
    assert 'not running' in watch.problems_of(str(f), True, now=10_000)[0]
    f.unlink()
    assert watch.problems_of(str(f), True) == ['health file is missing']
    assert watch.problems_of(str(f), False) is None


# ---------------------------------------------------------------- bot config

@pytest.fixture
def env(tmp_path, monkeypatch):
    for k in list(os.environ):
        if k.startswith(('TELEGRAM_', 'ANTHROPIC_', 'PIHOLE_', 'HEALTH_', 'NETWORK_')):
            monkeypatch.delenv(k)
    monkeypatch.setenv('DATA_DIR', str(tmp_path))
    monkeypatch.setenv('SECRETS_DIR', str(tmp_path / 'secrets'))
    monkeypatch.setenv('NETWORK_NOTES_FILE', str(tmp_path / 'none.md'))
    monkeypatch.setenv('TELEGRAM_ALLOWED_USERS', '123456789:Sam, 987654321:Robin')
    return tmp_path


def load_bot():
    sys.modules.pop('bot', None)
    return importlib.import_module('bot')


def test_secret_sources(env, monkeypatch):
    bot = load_bot()
    monkeypatch.setenv('ANTHROPIC_API_KEY', 'sk-ant-test')
    assert bot.secret('ANTHROPIC_API_KEY') == 'sk-ant-test'
    f = env / 'tok'
    f.write_text('from-file\n')
    monkeypatch.setenv('TELEGRAM_BOT_TOKEN_FILE', str(f))
    assert bot.secret('TELEGRAM_BOT_TOKEN') == 'from-file'
    (env / 'secrets').mkdir()
    (env / 'secrets' / 'pihole_password').write_text('docker-secret')
    assert bot.secret('PIHOLE_PASSWORD') == 'docker-secret'
    assert bot.secret('NOT_SET_ANYWHERE', required=False) is None
    with pytest.raises(SystemExit):
        bot.secret('NOT_SET_ANYWHERE')


def test_health_alert_reports_each_recipient(env):
    bot = load_bot()
    b = object.__new__(bot.Bot)
    class TG:
        def send(self, uid, text):
            if uid == 987654321:
                raise RuntimeError('Telegram sendMessage: 403 Forbidden')
    b.tg = TG()
    assert b.health_alert('x') == {123456789: True, 987654321: False}
    assert b.health_alert('x', [987654321, 555]) == {987654321: False}   # 555: not a recipient


def test_users_and_prompt(env):
    bot = load_bot()
    assert bot.USERS == {123456789: 'Sam', 987654321: 'Robin'}
    p = bot.build_system_prompt(bot.USERS, 'The TV is "lgtv".', False, False, False, True)
    assert 'Robin, Sam' in p and 'lgtv' in p and 'propose_allowlist_change' in p
    assert '{{' not in p and 'service_status' not in p and 'LAN' not in p
    p2 = bot.build_system_prompt(bot.USERS, '', True, True, True, False)
    assert 'service_status' in p2 and 'container_status' in p2 and 'unfiltered resolver on the LAN' in p2
    assert 'You cannot change Pi-hole' in p2 and "What the owner says" not in p2


def test_active_tools(env):
    bot = load_bot()
    names = [t.name for t in bot.active_tools(False, False, False, True)]
    assert 'service_status' not in names and 'container_status' not in names
    assert names[-1] == 'propose_allowlist_change'
    ro = bot.active_tools(True, False, False, False)
    assert 'propose_allowlist_change' not in [t.name for t in ro]
    assert all('PLACEHOLDER' not in t.description for t in ro)


# ---------------------------------------------------------------- Pi-hole change approvals

SAM, ROBIN = 123456789, 987654321


class FakeTelegram:
    def __init__(self):
        self.sent, self.edits, self.answers, self.fail_edit = [], [], [], False

    def send(self, chat_id, text, buttons=None):
        self.sent.append((chat_id, text, buttons))
        return {'message_id': 100 + len(self.sent)}

    def edit(self, chat_id, message_id, text, buttons=None):
        if self.fail_edit:
            raise RuntimeError('Telegram editMessageText: timed out')
        self.edits.append((chat_id, message_id, text, buttons))

    def call(self, method, **params):
        assert method == 'answerCallbackQuery'
        self.answers.append(params['text'])


@pytest.fixture
def approvals(env, fake_pihole, monkeypatch):
    bot = load_bot()
    monkeypatch.setattr(tools, '_client', tools.PiHole(fake_pihole, 'app-pass'))
    b = bot.Bot.__new__(bot.Bot)
    b.tg, b.proposals, b.plock, b.next_id = FakeTelegram(), {}, threading.Lock(), 0
    conv = bot.Conversation()
    conv.chat_id = conv.uid = SAM          # a private chat's id is the user's id
    return bot, b, conv


def propose(b, conv, **a):
    b.propose(conv, 'Sam', {'reason': 'testing', **a})
    chat, text, buttons = b.tg.sent[-1]
    return text, buttons[0][0]['callback_data'], 100 + len(b.tg.sent)


def tap(b, data, mid, uid=SAM, chat=SAM):
    b.on_callback({'id': 'cq', 'from': {'id': uid}, 'data': data,
                   'message': {'message_id': mid, 'chat': {'id': chat}}})
    return b.tg.answers[-1]


def audit_lines(env):
    f = env / 'audit.jsonl'
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


def test_add_shows_group_scope_and_opaque_id(approvals):
    bot, b, conv = approvals
    text, data, mid = propose(b, conv, action='add', domain='shop.example.com')
    assert 'Default (#0)' in text and 'every device in the house' not in text
    pid = data.split(':')[1]
    assert len(pid) >= 10 and not pid.isdigit() and '#1' in text
    assert tap(b, data, mid) == 'Done.'
    assert FakePiHole.allow[0]['groups'] == [0] and FakePiHole.allow[0]['enabled'] is True
    assert b.proposals[pid]['state'] == 'applied'


def test_undo_restores_disabled_group_entry(approvals, env):
    bot, b, conv = approvals
    FakePiHole.allow = [{'domain': 'shop.example.com', 'kind': 'exact', 'type': 'allow',
                         'comment': 'kids tablet only', 'groups': [2], 'enabled': False}]
    text, data, mid = propose(b, conv, action='remove', domain='shop.example.com')
    assert 'Kids (#2)' in text and 'disabled' in text
    assert tap(b, data, mid) == 'Done.' and FakePiHole.allow == []
    undo = b.tg.edits[-1][3][0][0]['callback_data']
    assert tap(b, undo, mid) == 'Undone.'
    e = FakePiHole.allow[0]
    assert (e['groups'], e['enabled'], e['comment']) == ([2], False, 'kids tablet only')
    assert [r['action'] for r in audit_lines(env)] == ['remove', 'undo-remove (restored)']
    assert tap(b, undo, mid) == 'Already undone.' and FakePiHole.writes == 2


def test_delivery_failures_after_apply_keep_it_applied(approvals, env, monkeypatch):
    bot, b, conv = approvals
    text, data, mid = propose(b, conv, action='add', domain='shop.example.com')
    real_audit = bot.audit
    monkeypatch.setattr(bot, 'audit', lambda **r: (_ for _ in ()).throw(OSError('disk full')))
    b.tg.fail_edit = True
    assert tap(b, data, mid) == 'Done.'
    p = b.proposals[data.split(':')[1]]
    assert p['state'] == 'applied' and FakePiHole.writes == 1 and b.tg.edits == []
    monkeypatch.setattr(bot, 'audit', real_audit)
    b.tg.fail_edit = False
    assert tap(b, data, mid) == 'Already applied.'      # duplicate tap: no second write...
    assert FakePiHole.writes == 1 and len(FakePiHole.allow) == 1
    assert [r['action'] for r in audit_lines(env)] == ['add']   # ...but audit and edit retried
    assert '✅ Done' in b.tg.edits[-1][2] and b.tg.edits[-1][3]


def test_ambiguous_write_is_reconciled(approvals, monkeypatch):
    bot, b, conv = approvals
    real_add = tools.allowlist_add

    def took_then_timed_out(*a):
        real_add(*a)
        raise tools.ToolError('Pi-hole API unreachable (timed out)')
    monkeypatch.setattr(tools, 'allowlist_add', took_then_timed_out)
    text, data, mid = propose(b, conv, action='add', domain='a.example.com')
    assert tap(b, data, mid) == 'Done.' and b.proposals[data[3:]]['state'] == 'applied'

    monkeypatch.setattr(tools, 'allowlist_add', lambda *a: (_ for _ in ()).throw(tools.ToolError('refused')))
    text, data, mid = propose(b, conv, action='add', domain='b.example.com')
    assert tap(b, data, mid).startswith('Failed, nothing changed')
    assert b.proposals[data[3:]]['state'] == 'pending'
    monkeypatch.setattr(tools, 'allowlist_add', real_add)
    assert tap(b, data, mid) == 'Done.' and len(FakePiHole.allow) == 2


def test_wrong_actor_or_message_rejected(approvals):
    bot, b, conv = approvals
    text, data, mid = propose(b, conv, action='add', domain='shop.example.com')
    assert tap(b, data, mid, uid=ROBIN, chat=ROBIN) == 'Not yours.'
    assert tap(b, data, mid, uid=ROBIN) == 'Not yours.'
    assert tap(b, data, mid + 1) == 'Not yours.'
    assert tap(b, data, mid, chat=ROBIN) == 'Not yours.'
    assert tap(b, data, mid, uid=555) == 'Not allowed.'
    assert 'expired' in tap(b, 'ok:guessed', mid)
    assert 'expired' in tap(b, 'ok:1', mid)
    assert FakePiHole.writes == 0 and b.proposals[data[3:]]['state'] == 'pending'


def test_expired_and_stale_refused(approvals):
    bot, b, conv = approvals
    text, data, mid = propose(b, conv, action='add', domain='old.example.com')
    b.proposals[data[3:]]['created'] = time.time() - bot.PROPOSAL_TTL - 1
    assert tap(b, data, mid) == 'Expired.' and FakePiHole.writes == 0

    text, data, mid = propose(b, conv, action='add', domain='shop.example.com')
    theirs = {'domain': 'shop.example.com', 'kind': 'exact', 'type': 'allow', 'comment': 'admin',
              'groups': [2], 'enabled': True}
    FakePiHole.allow.append(theirs)                     # an admin added it meanwhile
    assert tap(b, data, mid) == 'Pi-hole changed since. Ask again.'
    assert FakePiHole.allow == [theirs] and FakePiHole.writes == 0
    assert 'Nothing was overwritten' in b.tg.edits[-1][2]

    FakePiHole.allow = []
    text, data, mid = propose(b, conv, action='add', domain='shop.example.com')
    assert tap(b, data, mid) == 'Done.'
    FakePiHole.allow[0]['enabled'] = False              # changed after it was applied
    undo = b.tg.edits[-1][3][0][0]['callback_data']
    assert tap(b, undo, mid) == 'Pi-hole changed since. Ask again.'
    assert len(FakePiHole.allow) == 1 and FakePiHole.writes == 1


# ---------------------------------------------------------------- daily budget

class BudgetModel:
    """Stands in for the Anthropic client: every request asks for one more tool call (or answers,
    with answer=True) and costs 1k input + 10k output tokens ($0.102 on the Sonnet prices)."""
    def __init__(self, answer=False, delay=0.0):
        from types import SimpleNamespace as NS
        self.NS, self.answer, self.delay, self.calls = NS, answer, delay, 0
        self.lock = threading.Lock()
        self.beta = NS(messages=NS(create=self.create))

    def create(self, **kw):
        with self.lock:
            self.calls += 1
        time.sleep(self.delay)
        usage = self.NS(input_tokens=1000, output_tokens=10000, cache_creation_input_tokens=0,
                        cache_read_input_tokens=0)
        block = (self.NS(type='text', text='done') if self.answer else
                 self.NS(type='tool_use', id=f't{self.calls}', name='pihole_status', input={}))
        return self.NS(stop_reason='end_turn' if self.answer else 'tool_use', usage=usage, content=[block])


@pytest.fixture
def budget_bot(env, monkeypatch):
    monkeypatch.setenv('DAILY_BUDGET_USD', '1.00')
    monkeypatch.setenv('MODEL', 'claude-sonnet-5-5')
    bot = load_bot()
    monkeypatch.setitem(bot.READ_TOOLS, 'pihole_status', lambda a: {'blocking': 'enabled'})
    day = [datetime.date(2026, 12, 6)]

    def make(model):
        b = object.__new__(bot.Bot)
        b.provider, b.system, b.tools = bot.providers.AnthropicProvider(None, client=model), 'sys', []
        b.ledger = bot.Ledger(clock=lambda: day[0])
        return b
    return bot, make, day


def test_budget_stops_a_multi_round_turn(budget_bot):
    bot, make, _ = budget_bot
    model = BudgetModel()
    b = make(model)
    reply = b.ask_claude(bot.Conversation(), 'Sam', 'loop forever')
    assert reply == bot.BUDGET_USED_UP
    assert model.calls == 10  # $0.102 each: admitted while under $1, refused at $1.02
    assert b.ledger.reserved == 0 and b.ledger.remaining() < 0


def test_concurrent_chats_overshoot_by_one_request_at_most(budget_bot):
    bot, make, _ = budget_bot
    model = BudgetModel(answer=True, delay=0.05)
    b = make(model)
    b.ledger.spent = 0.95  # room for one request; without reservations all 12 would get in
    replies = []
    threads = [threading.Thread(target=lambda: replies.append(
        b.ask_claude(bot.Conversation(), 'Sam', 'hi'))) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(replies) == 12 and replies.count('done') == 1 and model.calls == 1
    assert b.ledger.spent == pytest.approx(0.95 + 0.102)
    assert b.ledger.reserved == 0


def test_failed_request_releases_and_day_rollover_resets(budget_bot):
    bot, make, day = budget_bot
    b = make(BudgetModel(answer=True))

    def boom(**kw):
        raise RuntimeError('network down')
    b.provider.client = BudgetModel()
    b.provider.client.beta.messages.create = boom
    with pytest.raises(RuntimeError):
        b.ask_claude(bot.Conversation(), 'Sam', 'hi')
    assert b.ledger.reserved == 0 and b.ledger.spent == 0

    b.ledger.spent = 5.0
    assert b.ledger.reserve(0) is None
    day[0] = datetime.date(2026, 12, 7)
    assert b.ledger.remaining() == bot.DAILY_BUDGET
    b.provider.client = BudgetModel(answer=True)
    assert b.ask_claude(bot.Conversation(), 'Sam', 'hi') == 'done'


def test_busy_when_all_turn_slots_are_taken(budget_bot, monkeypatch):
    bot, make, _ = budget_bot
    b = make(BudgetModel(answer=True))
    b.convs, b.ignored, sent = {}, {}, []
    b.tg = type('TG', (), {'send': lambda self, chat, text, buttons=None: sent.append(text)})()
    monkeypatch.setattr(bot, 'TURNS', threading.BoundedSemaphore(1))
    monkeypatch.setattr(bot, 'TURN_WAIT', 0.01)
    bot.TURNS.acquire()
    b.on_message({'from': {'id': 123456789}, 'chat': {'id': 1, 'type': 'private'}, 'text': 'hi'})
    assert sent == ["I'm busy with other questions. Try again in a minute."]


# ---------------------------------------------------------------- logging

class FakeModel:
    """Plays back canned responses in place of the Anthropic client."""
    def __init__(self, *responses):
        from types import SimpleNamespace as NS
        self.NS, self.responses = NS, list(responses)
        self.beta = NS(messages=NS(create=self.create))

    def create(self, **kw):
        stop, blocks = self.responses.pop(0)
        usage = self.NS(input_tokens=100, output_tokens=50, cache_creation_input_tokens=0,
                        cache_read_input_tokens=0)
        return self.NS(stop_reason=stop, usage=usage, content=[self.NS(**b) for b in blocks])


def fake_bot(bot, model):
    b = object.__new__(bot.Bot)
    b.provider = bot.providers.AnthropicProvider(None, client=model)
    b.ledger, b.system, b.tools = bot.Ledger(), 'sys', []
    return b


def run_tool_turn(bot, monkeypatch):
    monkeypatch.setitem(bot.READ_TOOLS, 'recent_queries', lambda a: [
        {'domain': 'secret-shop.example.com', 'clients': ['robins-iphone', '192.0.2.44']}])
    model = FakeModel(
        ('tool_use', [{'type': 'tool_use', 'id': 't1', 'name': 'recent_queries',
                       'input': {'client': 'robins-iphone', 'domain_contains': 'secret-shop'}}]),
        ('end_turn', [{'type': 'text', 'text': 'secret-shop.example.com is blocked on robins-iphone.'}]))
    reply = fake_bot(bot, model).ask_claude(bot.Conversation(), 'Robin', 'why is secret-shop down?')
    assert 'secret-shop' in reply


SENSITIVE = ('secret-shop', 'robins-iphone', '192.0.2.44', 'Robin')


def test_info_logs_have_no_content(env, monkeypatch, caplog):
    monkeypatch.delenv('LOG_LEVEL', raising=False)
    bot = load_bot()
    caplog.set_level(logging.DEBUG)  # capture everything the bot's own level lets through
    run_tool_turn(bot, monkeypatch)
    text = caplog.text
    assert 'tool recent_queries ok in' in text and '1 items' in text and 'reply: ' in text
    assert not [s for s in SENSITIVE if s in text], text


@pytest.mark.parametrize('detail', ['minimal', 'full'])
def test_debug_logs_have_content(env, monkeypatch, caplog, detail):
    monkeypatch.setenv('LOG_LEVEL', 'debug')
    monkeypatch.setattr(tools, 'PROVIDER_DETAIL', detail)
    bot = load_bot()
    caplog.set_level(logging.DEBUG)
    run_tool_turn(bot, monkeypatch)
    # DEBUG shows what the model was given: in minimal mode the address is already an alias
    expected = SENSITIVE if detail == 'full' else tuple(s for s in SENSITIVE if s != '192.0.2.44')
    assert all(s in caplog.text for s in expected), caplog.text
    assert (detail == 'full') == ('192.0.2.44' in caplog.text)


# ---------------------------------------------------------------- what the model provider sees

_IPISH = re.compile(r'[0-9A-Fa-f:.]{2,}')


def ips_in(value):
    """Every IPv4/IPv6 address (also ip:port) anywhere in a JSON-able value."""
    found = set()
    for tok in _IPISH.findall(json.dumps(value)):
        for cand in (tok.strip('.:'), tok.strip('.:').rpartition(':')[0]):
            try:
                found.add(str(ipaddress.ip_address(cand)))
            except ValueError:
                pass
    return found


SECONDS = re.compile(r'\d:\d\d:\d\d')


@pytest.fixture
def infra(monkeypatch):
    """The operator's configured resolvers: Pi-hole at 192.168.1.2, the router at 192.168.1.1."""
    monkeypatch.setattr(tools, '_resolved', {})
    monkeypatch.setattr(tools, '_pihole_dns_setting', '192.168.1.2')
    monkeypatch.setattr(tools, '_lan_dns_setting', '192.168.1.1:5353')
    monkeypatch.setattr(tools, 'PIHOLE_API', 'http://192.168.1.2/api')
    monkeypatch.setattr(tools, 'PUBLIC_DNS', '1.1.1.1')
    monkeypatch.setattr(tools, 'PROVIDER_DETAIL', 'minimal')


def test_scrub_text_keeps_domains_and_rounds_times(infra):
    a = tools.Aliases()
    s = tools.scrub_text(
        'cafe.example.com v1.2 TLSv1.3 at 2026-12-06 10:05:07 from 192.168.1.40 '
        '[fe80::1c2b:3cff:fe4d:5e6f%en0] 2001:db8::7 mac aa:bb:cc:dd:ee:ff / AA-BB-CC-DD-EE-01 '
        'via 192.168.1.1:5353 and 192.168.1.2, answer 0.0.0.0 and :: from 8.8.4.4. '
        'started 2026-12-06T10:00:00.123Z', a)
    assert 'cafe.example.com v1.2 TLSv1.3 at 2026-12-06 10:05 from device-1' in s
    assert '[device-2]' in s and 'device-3' in s and s.count('[mac]') == 2
    assert 'via lan-dns:5353 and pihole,' in s and 'answer 0.0.0.0 and ::' in s
    assert 'from public-1.' in s and 'T10:00Z' in s
    assert ips_in(s) <= tools.KEEP_IPS
    assert tools.scrub_text('again 192.168.1.40', a) == 'again device-1'   # stable
    assert a.ip('device-1') == '192.168.1.40' and a.ip('pihole') is None   # roles don't map back


def test_minimal_recent_queries(query_pihole, infra):
    now = time.time()
    query_log(now - 30, 4, domain='shop.example.com', status='GRAVITY',
              client={'ip': '192.168.1.40', 'name': 'robins-iphone'})
    query_log(now - 20, 3, domain='shop.example.com', status='GRAVITY', client={'ip': '192.168.1.77'})
    query_log(now - 10, 2, domain='cdn.example.net', status='GRAVITY',
              client={'ip': '2001:db8::77', 'name': None})
    for i in range(45):
        query_log(now - 100 - i, 1, domain=f'ads{i}.example.org', status='GRAVITY',
                  client={'ip': f'192.168.1.{100 + i}'})
    raw = tools.recent_queries(minutes=10)
    a = tools.Aliases()
    m = tools.minimize('recent_queries', raw, a)
    assert ips_in(raw) and ips_in(m) <= tools.KEEP_IPS
    assert not SECONDS.search(json.dumps(m)) and SECONDS.search(json.dumps(raw))
    shop = next(g for g in m['domains'] if g['domain'] == 'shop.example.com')
    assert shop['count'] == 7 and 'robins-iphone' in shop['clients']   # names stay
    alias = next(c for c in shop['clients'] if c != 'robins-iphone')
    assert re.fullmatch(r'device-\d+', alias)
    assert len(m['domains']) == tools.MIN_GROUPS == m['groups_returned']
    assert m['groups_total'] == 47 and m['matching_rows'] == 54 and 'filter by' in m['note']
    # the same address keeps its alias in a later call, and the alias filters on that device
    m2 = tools.minimize('recent_queries', tools.recent_queries(
        **tools.unalias_args({'minutes': 10, 'client': alias}, a)), a)
    assert m2['filter_client'] == alias and m2['matching_rows'] == 3
    assert [g['clients'] for g in m2['domains']] == [[alias]]
    assert tools.minimize('recent_queries', raw, a, 'full') is raw


def fake_pihole_reads(monkeypatch, routes):
    monkeypatch.setattr(tools, 'pihole', lambda method, path, body=None, params=None: next(
        v for k, v in routes.items() if path.startswith(k)))


def test_minimal_why_blocked(monkeypatch, infra):
    now = time.time()
    monkeypatch.setattr(tools, 'device_name', lambda ip: {'192.168.1.40': 'robins-iphone'}.get(ip))
    fake_pihole_reads(monkeypatch, {
        '/search/': {'search': {
            'domains': [{'type': 'deny', 'kind': 'exact', 'domain': 'shop.example.com', 'enabled': True,
                         'comment': 'Sam: Robin spends too much here'}],
            'gravity': [{'type': 'block', 'domain': 'shop.example.com', 'enabled': True,
                         'address': 'https://user:pw@lists.example.net/ads.txt?token=s3cret',
                         'comment': 'private list from 192.168.1.9'}]}},
        '/queries': {'queries': [
            {'time': now - i * 61, 'type': 'A', 'domain': 'shop.example.com', 'status': 'DENYLIST',
             'cname': None, 'reply': {'type': 'IP'},
             'client': {'ip': ['192.168.1.40', '192.168.1.77', 'fd00::5'][i % 3], 'name': None}}
            for i in range(6)]}})
    raw = tools.why_blocked('shop.example.com')
    m = tools.minimize('why_blocked', raw, tools.Aliases())
    text = json.dumps(m)
    assert ips_in(raw) and ips_in(m) <= tools.KEEP_IPS and not SECONDS.search(text)
    for gone in ('Robin spends', 'private list', 's3cret', 'token', 'pw@', 'client_ip', 'reply'):
        assert gone not in text
    assert m['blocklist_entries_matching'][0]['adlist'] == 'https://lists.example.net/ads.txt'
    assert m['allow_or_deny_entries_matching'][0]['entry'] == 'shop.example.com'
    q = m['queries_last_24h']
    assert m['queries_last_24h_rows'] == 6 and len(q) == 1 and q[0]['count'] == 6
    assert q[0]['domain'] == 'shop.example.com' and q[0]['status'] == 'DENYLIST'
    assert q[0]['clients'] == ['device-1', 'device-2', 'robins-iphone']


def test_minimal_list_devices(monkeypatch, infra):
    devs = [{'ips': [{'ip': f'192.168.1.{10 + i}', 'name': f'host{i}' if i % 2 else None},
                     {'ip': f'2001:db8::{i + 1:x}', 'name': None}],
             'macVendor': 'Apple, Inc.', 'hwaddr': f'aa:bb:cc:dd:ee:{i:02x}',
             'lastQuery': 1765000000 + i, 'numQueries': 10 + i} for i in range(35)]
    fake_pihole_reads(monkeypatch, {'/network/devices': {'devices': devs}})
    monkeypatch.setattr(tools, 'device_name', lambda ip: None)
    raw = tools.list_devices()
    a = tools.Aliases()
    m = tools.minimize('list_devices', raw, a)
    assert ips_in(raw) and ips_in(m) <= tools.KEEP_IPS and not SECONDS.search(json.dumps(m))
    assert len(m['devices']) == tools.MIN_DEVICES and m['devices_total'] == 35
    first = m['devices'][0]                         # newest first: i = 34, no name
    assert set(first) == {'names', 'addresses', 'vendor', 'last_query', 'queries'}
    assert first['names'] == [] and first['vendor'] == 'Apple, Inc.'
    assert all(re.fullmatch(r'device-\d+', x) for x in first['addresses'])
    assert m['devices'][1]['names'] == ['host33']
    assert a.ip(first['addresses'][0]) == '192.168.1.44'
    assert tools.minimize('list_devices', raw, a) == m   # same aliases the second time


def test_minimal_dns_lookup(infra):
    raw = {'name': 'shop.example.com', 'type': 'A',
           'pihole': {'server': '192.168.1.2', 'rcode': 'NOERROR', 'ms': 3,
                      'answers': ['shop.example.com. A 0.0.0.0'], 'looks_blocked': True},
           'lan resolver (unfiltered)': {'server': '192.168.1.1:5353', 'rcode': 'NOERROR', 'ms': 9,
                                         'answers': ['shop.example.com. CNAME shop.cdn.example.net.',
                                                     'shop.cdn.example.net. A 93.184.216.34',
                                                     'shop.cdn.example.net. AAAA 2606:2800:220:1:248:1893:25c8:1946']},
           'public resolver (unfiltered)': {'server': '1.1.1.1', 'rcode': 'NOERROR', 'ms': 12,
                                            'answers': ['shop.cdn.example.net. A 93.184.216.34',
                                                        'nas.example.net. A 192.168.1.9']}}
    m = tools.minimize('dns_lookup', raw, tools.Aliases())
    assert ips_in(m) == {'0.0.0.0'}
    assert m['pihole']['server'] == 'pihole' and m['pihole']['looks_blocked'] is True
    assert m['lan resolver (unfiltered)']['server'] == 'lan-dns:5353'
    assert m['public resolver (unfiltered)']['server'] == 'public-dns'
    lan, pub = m['lan resolver (unfiltered)']['answers'], m['public resolver (unfiltered)']['answers']
    assert lan[0] == 'shop.example.com. CNAME shop.cdn.example.net.'
    assert lan[1] == pub[0] == 'shop.cdn.example.net. A public-1'      # same address, same alias
    assert lan[2].endswith('AAAA public-2') and pub[1] == 'nas.example.net. A device-1'
    assert tools.minimize('dns_lookup', raw, tools.Aliases(), 'full') is raw


class RecordingModel(FakeModel):
    def __init__(self, *responses):
        super().__init__(*responses)
        self.sent = []

    def create(self, **kw):
        self.sent.append(json.dumps(kw['messages'], default=lambda o: vars(o)))
        return super().create(**kw)


def tool_call(id, name, **input):
    return {'type': 'tool_use', 'id': id, 'name': name, 'input': input}


@pytest.mark.parametrize('detail', ['minimal', 'full'])
def test_tool_turn_gives_the_model_domains_not_addresses(env, query_pihole, infra, monkeypatch, detail):
    """End to end with the real query tools: "the shop app won't load on Robin's phone"."""
    monkeypatch.setattr(tools, 'PROVIDER_DETAIL', detail)
    bot = load_bot()
    now = time.time()
    query_log(now - 40, 3, domain='api.shop.example.com', status='GRAVITY',
              client={'ip': '192.168.1.40', 'name': 'robins-iphone'})
    query_log(now - 20, 2, domain='img.shop.example.com', status='GRAVITY',
              client={'ip': '192.168.1.77', 'name': None})
    query_log(now - 1, 50, domain='ok.example.com', client={'ip': '192.168.1.40', 'name': 'robins-iphone'})
    model = RecordingModel(
        ('tool_use', [tool_call('t1', 'recent_queries', minutes=10),
                      tool_call('t2', 'why_blocked', domain='api.shop.example.com')]),
        ('tool_use', [tool_call('t3', 'recent_queries', minutes=10,
                                client='device-1' if detail == 'minimal' else '192.168.1.77')]),
        ('end_turn', [{'type': 'text', 'text': 'api.shop.example.com is on a blocklist.'}]))
    reply = fake_bot(bot, model).ask_claude(bot.Conversation(), 'Robin', 'the shop app is broken')
    assert reply == 'api.shop.example.com is on a blocklist.'
    first, second = model.sent[1], model.sent[2][len(model.sent[1]) - 1:]
    for needed in ('api.shop.example.com', 'img.shop.example.com', 'robins-iphone', 'GRAVITY'):
        assert needed in first
    if detail == 'full':
        assert {'192.168.1.40', '192.168.1.77'} <= ips_in(first) and SECONDS.search(first)
        assert '192.168.1.77' in second
    else:
        assert ips_in(model.sent[2]) <= tools.KEEP_IPS and not SECONDS.search(model.sent[2])
        assert 'device-1' in first and 'PROVIDER' not in first
        # the alias the model passed back found the right device's queries
        assert 'img.shop.example.com' in second and 'api.shop.example.com' not in second
