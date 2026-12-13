"""Offline contract tests for the provider layer (#12): a fake Anthropic client records each
request and plays back canned responses. No credentials, no network."""
import importlib
import json
import os
import sys
from types import SimpleNamespace as NS

import anthropic
import httpx2 as httpx
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))

from galago_kit import providers  # noqa: E402


def text(t):
    return NS(type='text', text=t)


def tool_use(id, name, args):
    return NS(type='tool_use', id=id, name=name, input=args)


def resp(content, stop='end_turn', model=None, **usage):
    u = {'input_tokens': 100, 'output_tokens': 20, 'cache_creation_input_tokens': 0,
         'cache_read_input_tokens': 0, **usage}
    return NS(content=content, stop_reason=stop, model=model, usage=NS(**u))


class FakeClient:
    """Records every create() call; answers from a list of responses (or raises them)."""
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []
        self.messages = NS(create=lambda **kw: self._create(False, kw))
        self.beta = NS(messages=NS(create=lambda **kw: self._create(True, kw)))

    def _create(self, beta, kw):
        self.calls.append({'beta': beta, **kw})
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def api_error(cls, status):
    req = httpx.Request('POST', 'https://api.anthropic.com/v1/messages')
    return cls('nope', response=httpx.Response(status, request=req), body=None)


@pytest.fixture
def bot(tmp_path, monkeypatch):
    for k in list(os.environ):
        if k.startswith(('TELEGRAM_', 'ANTHROPIC_', 'PIHOLE_', 'HEALTH_', 'NETWORK_', 'MODEL',
                         'LLM_', 'OPENAI_', 'AWS_', 'EFFORT')):
            monkeypatch.delenv(k)
    monkeypatch.setenv('DATA_DIR', str(tmp_path))
    monkeypatch.setenv('NETWORK_NOTES_FILE', str(tmp_path / 'none.md'))
    monkeypatch.setenv('TELEGRAM_ALLOWED_USERS', '123456789:Sam')
    monkeypatch.setenv('MODEL', 'claude-sonnet-5-5')
    sys.modules.pop('bot', None)
    return importlib.import_module('bot')


def make(bot, client):
    b = object.__new__(bot.Bot)
    b.provider = providers.AnthropicProvider(None, client=client, fallbacks='default')
    b.ledger, b.system = bot.Ledger(), 'sys'
    b.tools = bot.active_tools(False, False, False, True)
    return b


# ---------------------------------------------------------------- requests

def test_request_keeps_caching_fallback_and_effort(bot):
    c = FakeClient(resp([text('All good.')]))
    assert make(bot, c).ask_claude(bot.Conversation(), 'Sam', 'hi') == 'All good.'
    call = c.calls[0]
    assert call['beta'] and call['betas'] == [providers.FALLBACK_BETA]
    assert call['fallbacks'] == 'default' and call['model'] == 'claude-sonnet-5-5'
    assert call['cache_control'] == {'type': 'ephemeral'}
    assert call['tools'][-1]['cache_control'] == {'type': 'ephemeral'}
    assert all('cache_control' not in t for t in call['tools'][:-1])
    assert call['output_config'] == {'effort': bot.EFFORT}
    assert call['tools'][0]['input_schema']['additionalProperties'] is False
    (user,) = call['messages']
    assert user['role'] == 'user' and user['content'][0]['text'].endswith('from Sam]\nhi')


def test_multi_tool_turn_matches_results_by_id(bot, monkeypatch):
    monkeypatch.setitem(bot.READ_TOOLS, 'pihole_status', lambda a: {'blocking': 'enabled'})
    monkeypatch.setitem(bot.READ_TOOLS, 'list_allowlist', lambda a: [])
    c = FakeClient(
        resp([text('Checking.'), tool_use('a', 'pihole_status', {}),
              tool_use('b', 'list_allowlist', {}), tool_use('c', 'pihole_status', ['bad']),
              tool_use('d', 'reboot_router', {})], stop='tool_use'),
        resp([text('Blocking is on.')]))
    reply = make(bot, c).ask_claude(bot.Conversation(), 'Sam', 'is it on?')
    assert reply == 'Blocking is on.'
    sent = c.calls[1]['messages']
    assert sent[1]['role'] == 'assistant' and sent[1]['content'][0].text == 'Checking.'
    results = sent[2]['content']
    assert [r['tool_use_id'] for r in results] == ['a', 'b', 'c', 'd']
    assert json.loads(results[0]['content']) == {'blocking': 'enabled'}
    assert 'is_error' not in results[0] and 'is_error' not in results[1]
    assert results[2]['is_error'] and 'JSON object' in results[2]['content']
    assert results[3]['is_error'] and 'unknown tool' in results[3]['content']


def test_pause_resumes_and_refusal_resets(bot):
    paused = [NS(type='server_tool_use', id='s1', name='x', input={})]
    c = FakeClient(resp(paused, stop='pause_turn'), resp([], stop='refusal'))
    conv = bot.Conversation()
    reply = make(bot, c).ask_claude(conv, 'Sam', 'hi')
    assert 'declined' in reply and conv.messages == []
    assert c.calls[1]['messages'][1] == {'role': 'assistant', 'content': paused}


def test_context_tokens_from_usage(bot):
    c = FakeClient(resp([text('ok')], input_tokens=10, cache_read_input_tokens=5000,
                        cache_creation_input_tokens=300))
    conv = bot.Conversation()
    make(bot, c).ask_claude(conv, 'Sam', 'hi')
    assert conv.context_tokens == 5310


def test_haiku_gets_no_fallback(bot, monkeypatch):
    monkeypatch.setattr(bot, 'MODEL', 'claude-haiku-5-5')
    c = FakeClient(resp([text('ok')]))
    make(bot, c).ask_claude(bot.Conversation(), 'Sam', 'hi')
    assert not c.calls[0]['beta'] and 'fallbacks' not in c.calls[0]


# ---------------------------------------------------------------- errors

@pytest.mark.parametrize('cls,status,kind', [
    (anthropic.AuthenticationError, 401, 'auth'),
    (anthropic.PermissionDeniedError, 403, 'auth'),
    (anthropic.RateLimitError, 429, 'rate'),
    (anthropic.BadRequestError, 400, 'bad_request'),
    (anthropic.InternalServerError, 500, 'unavailable'),
])
def test_errors_are_normalized(cls, status, kind):
    p = providers.AnthropicProvider(None, client=FakeClient(api_error(cls, status)))
    with pytest.raises(providers.ProviderError) as e:
        p.turn(model='m', system='s', messages=[{'role': 'user', 'text': 'hi'}], max_tokens=10)
    assert (e.value.kind, e.value.type_name, e.value.status_code) == (kind, cls.__name__, status)


def test_non_sdk_errors_are_not_disguised():
    p = providers.AnthropicProvider(None, client=FakeClient(RuntimeError('a bug')))
    with pytest.raises(RuntimeError):
        p.turn(model='m', system='s', messages=[{'role': 'user', 'text': 'hi'}], max_tokens=10)


@pytest.mark.parametrize('err,says', [
    (api_error(anthropic.InternalServerError, 529), 'returned an error (529)'),
    (anthropic.APIConnectionError(request=httpx.Request('POST', 'https://x')), 'could not reach'),
])
def test_provider_error_reaches_the_person(bot, monkeypatch, err, says):
    b = make(bot, FakeClient(err))
    b.convs, b.ignored, sent = {}, {}, []
    b.tg = NS(send=lambda chat, t, buttons=None: sent.append(t) or {'message_id': 1},
              call=lambda *a, **k: {'message_id': 1}, edit=lambda *a, **k: None)
    b.on_message({'from': {'id': 123456789}, 'chat': {'id': 1, 'type': 'private'}, 'text': 'hi'})
    assert says in sent[-1]
    assert b.ledger.reserved == 0


# ---------------------------------------------------------------- turns and usage

def test_usage_attempts_after_fallback():
    r = resp([text('ok')], model='claude-sonnet-5-5', input_tokens=412, output_tokens=264,
             iterations=[NS(type='message', model='claude-opus-5-5', input_tokens=535,
                            output_tokens=0),
                         NS(type='fallback_message', model='claude-sonnet-5-5',
                            input_tokens=412, output_tokens=264)])
    t = providers.AnthropicProvider(None, client=FakeClient()).normalize(r, 'claude-opus-5-5')
    assert t.model == 'claude-sonnet-5-5' and t.usage.input_tokens == 412
    assert [(a.model, a.input_tokens) for a in t.attempts] == [
        ('claude-opus-5-5', 535), ('claude-sonnet-5-5', 412)]


def test_neutral_messages_to_anthropic():
    calls = [providers.ToolCall('a', 'dns_lookup', {'name': 'x.com'})]
    msgs = [{'role': 'user', 'text': 'hi'},
            {'role': 'assistant', 'text': '', 'tool_calls': calls, 'replay': None},
            {'role': 'tool_results', 'results': [providers.ToolResult('a', 'bad', True)]}]
    out = providers.AnthropicProvider._messages(msgs)
    assert out[1] == {'role': 'assistant', 'content': [
        {'type': 'tool_use', 'id': 'a', 'name': 'dns_lookup', 'input': {'name': 'x.com'}}]}
    assert out[2]['content'] == [
        {'type': 'tool_result', 'tool_use_id': 'a', 'content': 'bad', 'is_error': True}]
