"""Offline tests: no Telegram or Anthropic calls; Pi-hole is a local fake HTTP server."""
import datetime
import importlib
import json
import os
import sys
import threading
import time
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

    def log_message(self, *a):
        pass

    def _send(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path == '/api/auth':
            type(self).logins += 1
            if body.get('password') != self.password:
                return self._send(401, {'session': {'valid': False, 'message': 'password incorrect'}})
            sid = f'sid{self.logins}'
            self.sessions.add(sid)
            return self._send(200, {'session': {'valid': True, 'sid': sid, 'validity': 1800}})
        self._send(404, {})

    def do_GET(self):
        if self.headers.get('X-FTL-SID') not in self.sessions:
            return self._send(401, {'error': {'key': 'unauthorized'}})
        if self.path.startswith('/api/dns/blocking'):
            return self._send(200, {'blocking': 'enabled', 'timer': None})
        if self.path.startswith('/api/stats/summary'):
            return self._send(200, {'queries': {'total': 100, 'blocked': 7, 'percent_blocked': 7.0},
                                    'gravity': {'domains_being_blocked': 1234, 'last_update': 0},
                                    'clients': {'active': 3}})
        self._send(404, {})


@pytest.fixture
def fake_pihole():
    FakePiHole.sessions, FakePiHole.logins = set(), 0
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


# ---------------------------------------------------------------- services file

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


def test_watch_alerts_once_and_on_recovery(tmp_path):
    f = tmp_path / 'health.json'
    sent, st = [], {}
    watch.step('svc', str(f), st, 60, sent.append, now=1000)          # not set up yet: quiet
    assert sent == [] and not st.get('bad_since')
    f.write_text(json.dumps({'ok': False, 'problems': ['API key rejected'], 'ts': 1000}))
    watch.step('svc', str(f), st, 60, sent.append, now=1000)
    watch.step('svc', str(f), st, 60, sent.append, now=1000 + 30 * 60)  # 30 min: not yet
    assert sent == []
    f.write_text(json.dumps({'ok': False, 'problems': ['API key rejected'], 'ts': 1000 + 61 * 60}))
    watch.step('svc', str(f), st, 60, sent.append, now=1000 + 61 * 60)
    watch.step('svc', str(f), st, 60, sent.append, now=1000 + 62 * 60)  # no repeat
    assert len(sent) == 1 and 'API key rejected' in sent[0]
    f.write_text(json.dumps({'ok': True, 'ts': 1000 + 63 * 60}))
    watch.step('svc', str(f), st, 60, sent.append, now=1000 + 63 * 60)
    assert len(sent) == 2 and 'healthy again' in sent[1]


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
    names = [t['name'] for t in bot.active_tools(False, False, False, True)]
    assert 'service_status' not in names and 'container_status' not in names
    assert names[-1] == 'propose_allowlist_change'
    ro = bot.active_tools(True, False, False, False)
    assert 'propose_allowlist_change' not in [t['name'] for t in ro]
    assert 'cache_control' in ro[-1] and 'cache_control' not in bot.TOOL_DEFS[-1]
    assert all('PLACEHOLDER' not in t['description'] for t in ro)


# ---------------------------------------------------------------- daily budget

class FakeModel:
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
        b.claude, b.system, b.tools = model, 'sys', []
        b.ledger = bot.Ledger(clock=lambda: day[0])
        return b
    return bot, make, day


def test_budget_stops_a_multi_round_turn(budget_bot):
    bot, make, _ = budget_bot
    model = FakeModel()
    b = make(model)
    reply = b.ask_claude(bot.Conversation(), 'Sam', 'loop forever')
    assert reply == bot.BUDGET_USED_UP
    assert model.calls == 10  # $0.102 each: admitted while under $1, refused at $1.02
    assert b.ledger.reserved == 0 and b.ledger.remaining() < 0


def test_concurrent_chats_overshoot_by_one_request_at_most(budget_bot):
    bot, make, _ = budget_bot
    model = FakeModel(answer=True, delay=0.05)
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
    b = make(FakeModel(answer=True))

    def boom(**kw):
        raise RuntimeError('network down')
    b.claude = FakeModel()
    b.claude.beta.messages.create = boom
    with pytest.raises(RuntimeError):
        b.ask_claude(bot.Conversation(), 'Sam', 'hi')
    assert b.ledger.reserved == 0 and b.ledger.spent == 0

    b.ledger.spent = 5.0
    assert b.ledger.reserve(0) is None
    day[0] = datetime.date(2026, 12, 7)
    assert b.ledger.remaining() == bot.DAILY_BUDGET
    b.claude = FakeModel(answer=True)
    assert b.ask_claude(bot.Conversation(), 'Sam', 'hi') == 'done'


def test_busy_when_all_turn_slots_are_taken(budget_bot, monkeypatch):
    bot, make, _ = budget_bot
    b = make(FakeModel(answer=True))
    b.convs, b.ignored, sent = {}, {}, []
    b.tg = type('TG', (), {'send': lambda self, chat, text, buttons=None: sent.append(text)})()
    monkeypatch.setattr(bot, 'TURNS', threading.BoundedSemaphore(1))
    monkeypatch.setattr(bot, 'TURN_WAIT', 0.01)
    bot.TURNS.acquire()
    b.on_message({'from': {'id': 123456789}, 'chat': {'id': 1, 'type': 'private'}, 'text': 'hi'})
    assert sent == ["I'm busy with other questions. Try again in a minute."]
