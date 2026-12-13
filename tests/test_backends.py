"""Offline tests for the OpenAI, OpenAI-compatible (Ollama) and Bedrock backends (#12, #13):
fake clients record each request and play back canned responses. No credentials, no network."""
import json
import logging
import os
import sys
from types import SimpleNamespace as NS

import httpx2 as httpx
import openai
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))

from galago_kit import pricing  # noqa: E402
from galago_kit import providers  # noqa: E402
from test_providers import FakeClient, bot, resp, text  # noqa: E402,F401  (bot is a fixture)


def fake_openai(*responses):
    """Stands in for openai.OpenAI: records every create() call (Responses or Chat Completions)
    and answers from a list of responses (or raises them)."""
    queue, calls = list(responses), []

    def create(**kw):
        calls.append(kw)
        r = queue.pop(0)
        if isinstance(r, Exception):
            raise r
        return r
    return NS(responses=NS(create=create), chat=NS(completions=NS(create=create)),
              models=NS(retrieve=lambda model: NS(id=model)), calls=calls)


def oa_resp(output, model='gpt-x', status='completed', incomplete=None, cached=0):
    return NS(output=output, model=model, status=status,
              incomplete_details=NS(reason=incomplete) if incomplete else None,
              usage=NS(input_tokens=100, output_tokens=20,
                       input_tokens_details=NS(cached_tokens=cached)))


def oa_text(t):
    return {'type': 'message', 'role': 'assistant', 'content': [{'type': 'output_text', 'text': t}]}


def oa_call(id, name, args):
    return {'type': 'function_call', 'call_id': id, 'name': name, 'arguments': json.dumps(args)}


def cc_resp(content=None, calls=(), finish='stop', model='llama-x'):
    msg = NS(content=content, refusal=None, tool_calls=[
        NS(id=i, function=NS(name=n, arguments=json.dumps(a))) for i, n, a in calls] or None)
    return NS(choices=[NS(message=msg, finish_reason=finish)], model=model,
              usage=NS(prompt_tokens=100, completion_tokens=20, prompt_tokens_details=None))


def openai_error(cls, status):
    req = httpx.Request('POST', 'https://api.openai.com/v1/responses')
    return cls('nope', response=httpx.Response(status, request=req), body=None)


def ollama(*responses):
    c = fake_openai(*responses)
    return providers.OpenAICompatibleProvider(None, providers.OLLAMA_URL, name='ollama',
                                              client=c), c


def make(bot, provider, prices=None):
    b = object.__new__(bot.Bot)
    b.provider = provider
    b.ledger, b.system = bot.Ledger(prices=prices), 'sys'
    b.tools = bot.active_tools(False, False, False, True)
    return b


# ---------------------------------------------------------------- the question loop

def test_openai_tool_loop(bot, monkeypatch):
    monkeypatch.setitem(bot.READ_TOOLS, 'pihole_status', lambda a: {'blocking': 'enabled'})
    c = fake_openai(
        oa_resp([{'type': 'reasoning', 'id': 'r1', 'summary': [], 'encrypted_content': 'x'},
                 oa_call('c1', 'pihole_status', {})], cached=40),
        oa_resp([oa_text('Blocking is on.')]))
    b = make(bot, providers.OpenAIProvider(None, client=c), pricing.Prices(spec='gpt-x=1/10'))
    assert b.ask_claude(bot.Conversation(), 'Sam', 'is it on?') == 'Blocking is on.'
    kw = c.calls[0]
    assert kw['store'] is False and kw['instructions'] == 'sys'
    assert kw['reasoning'] == {'effort': 'medium'}
    assert {t['name'] for t in kw['tools']} >= {'pihole_status'}
    assert all(t['type'] == 'function' for t in kw['tools'])
    second = c.calls[1]['input']
    assert [i.get('type') or i.get('role') for i in second] == [
        'user', 'reasoning', 'function_call', 'function_call_output']
    assert json.loads(second[3]['output']) == {'blocking': 'enabled'}
    # 60 fresh + 40 cached input, 20 output, at $1 / $10 (cache reads 0.1x)
    assert b.ledger.spent == pytest.approx(2 * (100 * 1 + 20 * 10) / 1e6 - 40 * 0.9 / 1e6)


def test_effort_off(bot, monkeypatch):
    monkeypatch.setattr(bot, 'EFFORT', '')
    c = fake_openai(oa_resp([oa_text('hi')]))
    make(bot, providers.OpenAIProvider(None, client=c),
         pricing.Prices(spec='gpt-x=1/10')).ask_claude(bot.Conversation(), 'Sam', 'hi')
    assert 'reasoning' not in c.calls[0]


def test_ollama_tool_loop_is_free(bot, monkeypatch):
    monkeypatch.setitem(bot.READ_TOOLS, 'pihole_status', lambda a: {'blocking': 'enabled'})
    p, c = ollama(cc_resp(calls=[('call_1', 'pihole_status', {})], finish='stop'),
                  cc_resp('Blocking is on.'))
    b = make(bot, p, pricing.Prices(free={'ollama'}))
    monkeypatch.setattr(bot, 'LLM_PROVIDER', 'ollama')
    assert b.ask_claude(bot.Conversation(), 'Sam', 'is it on?') == 'Blocking is on.'
    sent = c.calls[1]['messages']
    assert [m['role'] for m in sent] == ['system', 'user', 'assistant', 'tool']
    assert sent[3]['tool_call_id'] == 'call_1'
    assert b.ledger.spent == 0 and b.ledger.reserve(10**6) == 0


def test_openai_refusal_resets(bot):
    c = fake_openai(oa_resp([{'type': 'message', 'content': [{'type': 'refusal', 'refusal': 'no'}]}]))
    conv = bot.Conversation()
    reply = make(bot, providers.OpenAIProvider(None, client=c),
                 pricing.Prices(spec='gpt-x=1/10')).ask_claude(conv, 'Sam', 'hi')
    assert 'declined' in reply and conv.messages == []


def test_bedrock_request(bot):
    c = FakeClient(resp([text('All good.')], model='anthropic.claude-sonnet-5-5'))
    b = make(bot, providers.BedrockProvider('us-east-1', client=c))
    assert b.ask_claude(bot.Conversation(), 'Sam', 'hi') == 'All good.'
    call = c.calls[0]
    assert call['model'] == 'anthropic.claude-sonnet-5-5'
    assert 'fallbacks' not in call and not call['beta']
    assert call['cache_control'] == {'type': 'ephemeral'}   # caching still on
    r = pricing.Prices(spec='').rate('claude-sonnet-5-5')   # Claude API rates
    assert b.ledger.spent == pytest.approx((100 * r.input + 20 * r.output) / 1e6)


# ---------------------------------------------------------------- adapters

@pytest.mark.parametrize('r,finish', [
    (oa_resp([{'type': 'message', 'content': [{'type': 'refusal', 'refusal': 'no'}]}]), 'refusal'),
    (oa_resp([], status='incomplete', incomplete='max_output_tokens'), 'max_tokens'),
    (oa_resp([], status='incomplete', incomplete='content_filter'), 'refusal'),
    (oa_resp([oa_call('c', 'x', {})]), 'tool_calls'),
    (oa_resp([oa_text('x')]), 'end'),
])
def test_openai_finish(r, finish):
    assert providers.OpenAIProvider(None, client=fake_openai()).normalize(r, 'm').finish == finish


def test_openai_drops_reasoning_it_cannot_resend():
    msgs = [{'role': 'user', 'text': 'q'},
            {'role': 'assistant', 'text': 'a', 'replay': [
                {'type': 'reasoning', 'id': 'r1', 'summary': []}, oa_text('a')]}]
    out = providers.OpenAIProvider._input(msgs)
    assert [i.get('type') for i in out] == [None, 'message']


@pytest.mark.parametrize('cls,status,kind', [
    (openai.AuthenticationError, 401, 'auth'), (openai.RateLimitError, 429, 'rate'),
    (openai.InternalServerError, 500, 'unavailable'), (openai.BadRequestError, 400, 'bad_request'),
])
def test_openai_errors_are_normalized(cls, status, kind):
    p = providers.OpenAIProvider(None, client=fake_openai(openai_error(cls, status)))
    with pytest.raises(providers.ProviderError) as e:
        p.turn(model='m', system='s', messages=[{'role': 'user', 'text': 'hi'}], max_tokens=10)
    assert e.value.kind == kind and e.value.status_code == status


def test_compatible_finish_mapping():
    p, _ = ollama()
    assert p.normalize(cc_resp('x', finish='length'), 'm').finish == 'max_tokens'
    assert p.normalize(cc_resp('x', finish='content_filter'), 'm').finish == 'refusal'
    assert p.normalize(cc_resp('x', finish='tool_calls'), 'm').finish == 'end'
    with pytest.raises(providers.ProviderError):
        p.normalize(NS(choices=[], model='m', usage=None), 'm')


def test_check_tools():
    p, _ = ollama(cc_resp(calls=[('c', 'ping', {})]))
    assert p.check_tools('qwen') is None
    p, _ = ollama(cc_resp('I cannot call tools.'))
    assert 'without calling' in p.check_tools('tiny')
    p, _ = ollama(openai_error(openai.BadRequestError, 400))
    assert 'refused a request with tools' in p.check_tools('tiny')
    p, _ = ollama(openai_error(openai.InternalServerError, 500))
    with pytest.raises(providers.ProviderError):
        p.check_tools('tiny')


@pytest.mark.parametrize('url,local', [
    ('http://ollama:11434/v1', True), ('http://localhost:8000/v1', True),
    ('http://192.168.1.10:11434/v1', True), ('http://gpu.lan:8000/v1', True),
    ('https://openrouter.ai/api/v1', False), ('https://8.8.8.8/v1', False), ('', False),
])
def test_is_local(url, local):
    assert providers.is_local(url) is local


def test_bedrock_ids_and_prices():
    assert providers.BedrockProvider.model_id('claude-haiku-5-5') == 'anthropic.claude-haiku-5-5'
    prices = pricing.Prices(spec='')
    assert prices.rate('anthropic.claude-opus-5-5') == prices.rate('claude-opus-5-5')
    with pytest.raises(ValueError):
        providers.BedrockProvider('us-east-1', client=FakeClient()).turn(
            model='claude-opus-5-5', system='s', messages=[], max_tokens=1,
            search=providers.Search(['imdb.com']))


def test_make(monkeypatch):
    for k in ('AWS_REGION', 'AWS_DEFAULT_REGION', 'LLM_BASE_URL', 'OPENAI_BASE_URL'):
        monkeypatch.delenv(k, raising=False)
    s = {}
    get = s.get
    with pytest.raises(ValueError, match='ANTHROPIC_API_KEY'):
        providers.make('anthropic', get)
    with pytest.raises(ValueError, match='OPENAI_API_KEY'):
        providers.make('openai', get)
    with pytest.raises(ValueError, match='AWS_REGION'):
        providers.make('bedrock', get)
    with pytest.raises(ValueError, match='LLM_BASE_URL'):
        providers.make('openai-compatible', get)
    with pytest.raises(ValueError, match='unknown'):
        providers.make('gemini', get)
    s['LLM_API_KEY'] = 'k'
    assert providers.make('openai', get).name == 'openai'
    assert providers.make('ollama', get).base_url == providers.OLLAMA_URL


# ---------------------------------------------------------------- startup

def test_llm_model_wins_over_model(bot, monkeypatch):
    import importlib
    monkeypatch.setenv('LLM_MODEL', 'qwen3:14b')
    sys.modules.pop('bot', None)
    assert importlib.import_module('bot').MODEL == 'qwen3:14b'


def test_ollama_startup(bot, monkeypatch):
    monkeypatch.setattr(bot, 'LLM_PROVIDER', 'ollama')
    with pytest.raises(SystemExit, match='a Claude model, but LLM_PROVIDER is ollama'):
        bot.start_provider()
    monkeypatch.setattr(bot, 'MODEL', 'qwen3:14b')
    monkeypatch.setattr(providers.OpenAICompatibleProvider, 'check_tools',
                        lambda self, model: 'qwen3:14b answered without calling the test tool')
    with pytest.raises(SystemExit, match='needs a model that calls tools'):
        bot.start_provider()

    def down(self, model):
        raise providers.ProviderError('unavailable', 'connection refused')
    monkeypatch.setattr(providers.OpenAICompatibleProvider, 'check_tools', down)
    p, prices = bot.start_provider()       # unreachable for now is not fatal; no price needed
    assert p.name == 'ollama' and prices.free == {'ollama'}


def test_openai_startup_needs_a_price(bot, monkeypatch):
    monkeypatch.setattr(bot, 'LLM_PROVIDER', 'openai')
    monkeypatch.setattr(bot, 'MODEL', 'gpt-x')
    monkeypatch.setenv('OPENAI_API_KEY', 'sk-test')
    with pytest.raises(SystemExit, match='no price for gpt-x'):
        bot.start_provider()
    monkeypatch.setenv('MODEL_PRICES', 'gpt-x=1.25/10')
    assert bot.start_provider()[0].name == 'openai'


def test_missing_credential(bot, monkeypatch):
    monkeypatch.setattr(bot, 'LLM_PROVIDER', 'bedrock')
    with pytest.raises(SystemExit, match='AWS_REGION'):
        bot.start_provider()


def test_redact_hides_every_credential(bot):
    f = bot.Redact({'tg-123': 'telegram-token', 'sk-abc': 'openai_api_key', None: 'x'})
    rec = logging.LogRecord('t', logging.INFO, '', 0, 'GET %s key %s', ('bot/tg-123', 'sk-abc'), None)
    f.filter(rec)
    assert rec.getMessage() == 'GET bot/<telegram-token> key <openai_api_key>'
