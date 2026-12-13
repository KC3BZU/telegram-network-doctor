"""Offline tests for metering the model that answered (#14): each billed attempt is priced at
the rate of the model that ran it, unknown prices are explicit, and a provider error after a
proposal neither repeats the proposal nor touches Pi-hole."""
import importlib
import json
import os
import sys
import threading
from types import SimpleNamespace as NS

import anthropic
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))

from galago_kit import providers  # noqa: E402
from test_providers import FakeClient, api_error, resp, text, tool_use  # noqa: E402


@pytest.fixture
def bot(tmp_path, monkeypatch):
    for k in list(os.environ):
        if k.startswith(('TELEGRAM_', 'ANTHROPIC_', 'PIHOLE_', 'HEALTH_', 'NETWORK_', 'MODEL',
                         'LLM_', 'OPENAI_', 'AWS_', 'EFFORT')):
            monkeypatch.delenv(k)
    monkeypatch.setenv('DATA_DIR', str(tmp_path))
    monkeypatch.setenv('NETWORK_NOTES_FILE', str(tmp_path / 'none.md'))
    monkeypatch.setenv('TELEGRAM_ALLOWED_USERS', '123456789:Sam')
    monkeypatch.setenv('MODEL', 'claude-opus-5-5')
    sys.modules.pop('bot', None)
    return importlib.import_module('bot')


def records(bot):
    with open(os.path.join(bot.DATA, 'usage.jsonl')) as f:
        return [json.loads(line) for line in f]


def make(bot, client):
    b = object.__new__(bot.Bot)
    b.provider = providers.AnthropicProvider(None, client=client, fallbacks='default')
    b.ledger, b.system = bot.Ledger(), 'sys'
    b.tools = bot.active_tools(False, False, False, True)
    return b


def test_fallback_attempts_priced_at_the_model_that_ran(bot):
    r = resp([text('Here you go.')], model='claude-sonnet-5-5', input_tokens=412_000,
             output_tokens=26_400,
             iterations=[NS(type='message', model='claude-opus-5-5', input_tokens=535_000,
                            output_tokens=0),
                         NS(type='fallback_message', model='claude-sonnet-5-5',
                            input_tokens=412_000, output_tokens=26_400)])
    b = make(bot, FakeClient(r))
    assert b.ask_claude(bot.Conversation(), 'Sam', 'hi') == 'Here you go.'
    opus, sonnet = 535_000 * 4 / 1e6, 412_000 * 2 / 1e6 + 26_400 * 10 / 1e6
    r1, r2 = records(bot)
    assert (r1['model'], r1['user'], r1['provider']) == ('claude-opus-5-5', 'Sam', 'anthropic')
    assert 'requested' not in r1 and r1['usd'] == pytest.approx(opus)
    assert (r2['model'], r2['requested']) == ('claude-sonnet-5-5', 'claude-opus-5-5')
    assert r2['usd'] == pytest.approx(sonnet)
    assert b.ledger.spent == pytest.approx(opus + sonnet) and b.ledger.reserved == 0
    # a restart rebuilds today's spend and the split by model
    again = bot.Ledger()
    assert again.spent == pytest.approx(b.ledger.spent)
    assert again.by_model == pytest.approx({'claude-opus-5-5': opus, 'claude-sonnet-5-5': sonnet})


def test_cache_reads_priced_per_model(bot):
    b = make(bot, FakeClient(resp([text('ok')], model='claude-opus-5-5', input_tokens=0,
                                  output_tokens=0, cache_read_input_tokens=1_000_000)))
    b.ask_claude(bot.Conversation(), 'Sam', 'hi')
    assert records(bot)[0]['usd'] == pytest.approx(0.20)   # Opus 5.5: $0.20, not 0.1 x $4


def test_unknown_responding_model_is_charged_at_the_ceiling(bot):
    b = make(bot, FakeClient(resp([text('ok')], model='claude-brand-new', input_tokens=1_000_000,
                                  output_tokens=0)))
    b.ask_claude(bot.Conversation(), 'Sam', 'hi')
    (r,) = records(bot)
    assert r['priced'] == 'ceiling' and r['requested'] == 'claude-opus-5-5'
    assert r['usd'] == pytest.approx(b.ledger.prices.ceiling().input)


def test_reserve_uses_the_configured_models_rate(bot):
    led = bot.Ledger()
    held = led.reserve(100_000)
    assert held == pytest.approx((100_000 * 5.0 + bot.MAX_TOKENS * 20.0) / 1e6)  # Opus 5.5


def test_usage_command_splits_by_model(bot):
    b = make(bot, FakeClient())
    b.ledger.by_model = {'claude-opus-5-5': 0.20, 'claude-sonnet-5-5': 0.05}
    b.ledger.spent = 0.25
    sent = []
    b.tg = NS(send=lambda chat, t, buttons=None: sent.append(t))
    b.convs, b.ignored = {}, {}
    b.on_message({'from': {'id': 123456789}, 'chat': {'id': 1, 'type': 'private'}, 'text': '/usage'})
    assert 'By model: claude-opus-5-5 $0.200, claude-sonnet-5-5 $0.050' in sent[0]


def test_unpriced_model_refuses_to_start(bot, monkeypatch):
    monkeypatch.setenv('ANTHROPIC_API_KEY', 'sk-ant-test')
    monkeypatch.setattr(bot, 'MODEL', 'some-new-model')
    with pytest.raises(SystemExit, match='no price for some-new-model'):
        bot.Bot()
    monkeypatch.setenv('MODEL_PRICES', 'oops')
    with pytest.raises(SystemExit, match='MODEL_PRICES entry'):
        bot.Bot()


def test_model_marked_ceiling_or_free(bot, monkeypatch):
    """MODEL_PRICES model=ceiling starts, reserving at the highest known rate; model=free
    reserves nothing. (pricing.py is shared with plex-ratingguard, which tests it fully.)"""
    monkeypatch.setenv('ANTHROPIC_API_KEY', 'sk-ant-test')
    monkeypatch.setattr(bot, 'MODEL', 'some-new-model')
    monkeypatch.setenv('MODEL_PRICES', 'some-new-model=ceiling')
    _, prices = bot.start_provider()
    assert bot.Ledger(prices=prices).reserve(1000) > 0
    monkeypatch.setenv('MODEL_PRICES', 'some-new-model=free')
    _, prices = bot.start_provider()
    assert bot.Ledger(prices=prices).reserve(1000) == 0.0


def test_openai_searches_are_priced(bot):
    p = bot.pricing.Prices(spec='gpt-x=1/8')
    assert p.cost(providers.Usage('openai', 'gpt-x', searches=2))[0] == pytest.approx(0.02)
    assert p.cost(providers.Usage('openai', 'odd', input_tokens=1))[1] == 'ceiling'


def test_provider_error_after_a_proposal_does_not_repeat_it(bot, monkeypatch):
    tools = bot.tools
    monkeypatch.setattr(tools, 'find_allow_entry', lambda d, w: None)
    monkeypatch.setattr(tools, 'group_names', lambda: {0: 'Default'})
    writes = []
    monkeypatch.setattr(tools, 'allowlist_add', lambda *a, **k: writes.append(a))
    monkeypatch.setattr(tools, 'allowlist_remove', lambda *a, **k: writes.append(a))
    proposal = {'action': 'add', 'domain': 'shop.example.com', 'wildcard': False,
                'reason': 'The shop app needs it.'}
    c = FakeClient(resp([tool_use('p1', 'propose_allowlist_change', proposal)], stop='tool_use'),
                   api_error(anthropic.InternalServerError, 529))
    b = make(bot, c)
    b.convs, b.ignored, b.proposals, b.next_id = {}, {}, {}, 0
    b.plock = threading.Lock()
    sent = []
    b.tg = NS(send=lambda chat, t, buttons=None: sent.append((t, buttons)) or {'message_id': len(sent)},
              call=lambda *a, **k: {'message_id': 99}, edit=lambda *a, **k: None)
    b.on_message({'from': {'id': 123456789}, 'chat': {'id': 1, 'type': 'private'},
                  'text': 'the shop app is broken'})
    proposals = [t for t, buttons in sent if buttons]
    assert len(proposals) == 1 and 'shop.example.com' in proposals[0]
    assert 'returned an error (529)' in sent[-1][0]
    assert len(b.proposals) == 1 and next(iter(b.proposals.values()))['state'] == 'pending'
    assert writes == [] and len(c.calls) == 2                 # no retry, no Pi-hole write
    assert b.convs[1].messages == []                          # the next question starts fresh
