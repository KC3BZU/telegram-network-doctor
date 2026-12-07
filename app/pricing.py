"""What a model attempt cost, for the daily budgets.

Rates are USD per million tokens. A 5-minute cache write costs 1.25x input unless a rate says
otherwise. These are estimates for the caps; the provider's console has the real bill.

Built-in rates cover current Anthropic models, also as Amazon Bedrock names them
(anthropic.claude-...; Bedrock's global endpoint bills the same rates; regional endpoints add
10 percent, so price those with MODEL_PRICES). Any other model is priced with MODEL_PRICES:
  MODEL_PRICES="some-model=1.25/10,other=0.5/2/0.05"
  (input/output[/cache read[/cache write]], USD per million tokens)
A model with no rate is "unpriced". Callers decide what that means: the bots refuse to start
with an unpriced configured model, and price an unexpected one (say, a fallback target added
after this table was written) at the highest known rate, so a budget is never under-counted.

This module is kept the same in plex-ratingguard and telegram-network-doctor.
"""
import dataclasses
import logging
import os

log = logging.getLogger('pricing')


@dataclasses.dataclass(frozen=True)
class Rate:
    input: float
    output: float
    cache_read: float = None    # default 0.1 x input
    cache_write: float = None   # default 1.25 x input
    # Prompts over long_from tokens are billed at the long_* rates (Claude Haiku 5.5).
    long_from: int = 0
    long_input: float = 0.0
    long_output: float = 0.0

    def cost(self, u):
        prompt = u.input_tokens + u.cache_read_input_tokens + u.cache_creation_input_tokens
        pin, pout = self.input, self.output
        cr = self.cache_read if self.cache_read is not None else pin * 0.1
        cw = self.cache_write if self.cache_write is not None else pin * 1.25
        if self.long_from and prompt > self.long_from:
            scale = self.long_input / pin
            pin, pout, cr, cw = self.long_input, self.long_output, cr * scale, cw * scale
        return (u.input_tokens * pin + u.output_tokens * pout
                + u.cache_read_input_tokens * cr + u.cache_creation_input_tokens * cw) / 1e6


# Anthropic first-party API rates (platform.claude.com pricing, checked 2026-12-07).
ANTHROPIC = {
    'claude-fable-5-2': Rate(8.0, 40.0, cache_read=0.20),
    'claude-fable-5-1': Rate(10.0, 50.0, cache_read=0.25),
    'claude-fable-5': Rate(10.0, 50.0, cache_read=1.00),
    'claude-opus-5-5': Rate(4.0, 20.0, cache_read=0.20),
    'claude-opus-5': Rate(5.0, 25.0),
    'claude-opus-4-8': Rate(5.0, 25.0),
    'claude-opus-4-7': Rate(5.0, 25.0),
    'claude-opus-4-6': Rate(5.0, 25.0),
    'claude-sonnet-5-5': Rate(2.0, 10.0, cache_read=0.10),
    'claude-sonnet-5': Rate(2.0, 10.0),
    'claude-sonnet-4-6': Rate(3.0, 15.0),
    'claude-haiku-5-5': Rate(0.10, 0.50, long_from=100_000, long_input=0.50, long_output=2.50),
    'claude-haiku-4-5': Rate(1.0, 5.0),
}
# Provider-hosted web search, USD per search.
SEARCH_USD = {'anthropic': 0.01}


def parse(spec):
    """MODEL_PRICES text -> {model: Rate}. Raises ValueError naming the bad entry."""
    out = {}
    for part in (spec or '').split(','):
        part = part.strip()
        if not part:
            continue
        model, _, nums = part.partition('=')
        try:
            vals = [float(x) for x in nums.split('/')]
            if not model.strip() or not 2 <= len(vals) <= 4 or min(vals) < 0:
                raise ValueError
        except ValueError:
            raise ValueError(f'MODEL_PRICES entry {part!r}: use model=input/output'
                             '[/cache_read[/cache_write]] in USD per million tokens') from None
        out[model.strip()] = Rate(*vals)
    return out


class Prices:
    """Rates for every model the bot may be billed for. free: providers that cost nothing
    (local models); their usage is recorded at $0."""
    def __init__(self, spec=None, free=()):
        self.rates = dict(ANTHROPIC)
        self.rates.update(parse(os.environ.get('MODEL_PRICES', '') if spec is None else spec))
        self.free = set(free)
        self._warned = set()

    def rate(self, model):
        """The rate for a model id, also as Amazon Bedrock spells it (anthropic.claude-...,
        or with a global./us./eu. inference-profile prefix): an exact MODEL_PRICES entry wins."""
        if model in self.rates:
            return self.rates[model]
        base = model.rpartition('anthropic.')[2] if 'anthropic.' in model else None
        return self.rates.get(base) if base else None

    def known(self, provider, model):
        return provider in self.free or self.rate(model) is not None

    def ceiling(self):
        return max(self.rates.values(), key=lambda r: r.input + r.output)

    def cost(self, u):
        """(usd, priced) for one attempt. priced is 'free', 'rate', or 'ceiling' (no rate for
        this model: charged at the highest known rate, and logged once)."""
        if u.provider in self.free:
            return 0.0, 'free'
        rate, how = self.rate(u.model), 'rate'
        if rate is None:
            rate, how = self.ceiling(), 'ceiling'
            if u.model not in self._warned:
                self._warned.add(u.model)
                log.warning('no price for model %s: counting it at the highest known rate; '
                            'set MODEL_PRICES to price it', u.model)
        return rate.cost(u) + u.searches * SEARCH_USD.get(u.provider, 0.0), how
