"""Render the README's mock-ups of the bot's Telegram messages (docs/*.png).

They are illustrations, not captures: the text follows the bot's real message formats
(progress message, proposal, answers), with a generic user, made-up devices, domains and
numbers. Needs `pip install playwright` and a Chromium (`playwright install chromium`, or set
CHROME to a Chrome/Chromium binary).

    python docs/make_screenshots.py
"""
import base64, html, os, re, sys
from playwright.sync_api import sync_playwright

HERE = os.path.dirname(os.path.abspath(__file__))
LOGO = os.path.join(HERE, '..', 'assets', 'networkdoctor-logo.png')
OUT = HERE
logo = 'data:image/png;base64,' + base64.b64encode(open(LOGO, 'rb').read()).decode()

CSS = """
*{box-sizing:border-box;margin:0}
body{background:#0e1621;font:15px/1.38 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#e9edf1;width:440px}
.top{display:flex;align-items:center;gap:10px;padding:10px 14px;background:#17212b;border-bottom:1px solid #0b1219}
.top img{width:40px;height:40px;border-radius:50%}
.top b{display:block;font-size:16px}.top span{font-size:13px;color:#7f91a4}
.feed{padding:12px 10px 16px;display:flex;flex-direction:column;gap:8px;
 background:radial-gradient(circle at 20% 10%,#1a2633 0,#0e1621 60%)}
.m{max-width:86%;padding:7px 11px 6px;border-radius:14px;white-space:pre-wrap;word-wrap:break-word;position:relative}
.in{align-self:flex-start;background:#182533;border-bottom-left-radius:4px}
.out{align-self:flex-end;background:#2b5278;border-bottom-right-radius:4px}
.t{font-size:11.5px;color:#7f91a4;float:right;margin:6px 0 -2px 10px}
.out .t{color:#8fb3d6}
.cmd{color:#6ab3f3}
.wrap{align-self:flex-start;max-width:86%;display:flex;flex-direction:column;gap:3px}
.wrap .m{max-width:100%}
.kb{display:flex;gap:3px}
.kb div{flex:1;text-align:center;padding:8px 6px;border-radius:9px;background:rgba(24,37,51,.85);
 font-size:14px;font-weight:500;color:#fff;border:1px solid #22344a;white-space:nowrap}
.day{align-self:center;font-size:13px;color:#cfd8e1;background:rgba(0,0,0,.35);padding:3px 10px;border-radius:12px;margin:2px 0 4px}
"""

def msg(text, side='in', t='14:02', buttons=None):
    body = html.escape(text).replace('/new', '<span class="cmd">/new</span>') \
        .replace('/usage', '<span class="cmd">/usage</span>')
    body = re.sub(r'\b(TV|PG)-', '\\1\u2011', body)   # keep ratings on one line
    bubble = f'<div class="m {side}">{body}<span class="t">{t}</span></div>'
    if not buttons:
        return bubble
    rows = ''.join('<div class="kb">' + ''.join('<div>' + html.escape(b).replace('TV-', 'TV\u2011') + '</div>' for b in row) + '</div>'
                   for row in buttons)
    return f'<div class="wrap">{bubble}{rows}</div>'

def page(parts):
    return (f'<html><head><meta charset="utf-8"><style>{CSS}</style></head><body>'
            f'<div class="top"><img src="{logo}"><div><b>Network Doctor</b><span>bot</span></div></div>'
            f'<div class="feed"><div class="day">Saturday</div>{"".join(parts)}</div></body></html>')

SCENES = {
'blocked': [
    msg("The link in the school newsletter email won't open on my phone. Just a blank page.", 'out', t='08:12'),
    msg("🔎 Checking what your phone had blocked in the last few minutes, then the link's domain.\n"
        "✓ Reading recent Pi-hole blocks for sams-iphone\n"
        "💬 One blocked domain stands out: links.mailsend-demo.com.\n"
        "✓ Checking Pi-hole's lists for links.mailsend-demo.com\n"
        "✓ Looking up links.mailsend-demo.com on Pi-hole and other resolvers\n"
        "✅ Done in 11 s, answer below", t='08:12'),
    msg("Yes, the Pi-hole is blocking it.\n\n"
        "Newsletter links first go through links.mailsend-demo.com, the mailing service's click "
        "tracker, and that name is on your blocklist, so the page never loads. The school site "
        "itself is fine.\n\n"
        "Allowing it means that service can count clicks again. If that's OK, tap Allow below, "
        "wait a minute, and open the link again.", t='08:12'),
    msg("Proposed change #4127\nAllow: links.mailsend-demo.com (this exact name only)\n"
        "Why: Newsletter links from the school go through this click-tracking domain.\n\n"
        "Applies to devices in the Pi-hole group Default (#0). On most setups that is "
        "every device; a device you moved out of that group is not affected.", t='08:12',
        buttons=[['✅ Allow', '✖️ Cancel']]),
],
'not-blocked': [
    msg("is the network blocking the weather site? It just spins", 'out', t='17:40'),
    msg("🔎 Comparing Pi-hole's answer with a public resolver, and testing the site directly.\n"
        "✓ Looking up forecast-demo.com on Pi-hole and other resolvers\n"
        "✓ Testing forecast-demo.com from here, bypassing Pi-hole\n"
        "✅ Done in 7 s, answer below", t='17:40'),
    msg("No, the network isn't blocking it.\n\n"
        "Pi-hole gives the same address as a public resolver, and nothing for forecast-demo.com "
        "was blocked in the last 30 minutes. But the site itself answers with \"503 Service "
        "Unavailable\" even from here, bypassing Pi-hole, so it's down on their end.\n\n"
        "Nothing to fix at home. Try again later, or use the app if you have it.", t='17:40'),
],
'services': [
    msg("Is Jellyfin down? Movies won't start on the TV", 'out', t='20:05'),
    msg("🔎 Checking Jellyfin directly and through the proxy, plus its container.\n"
        "✓ Checking jellyfin\n"
        "💬 Jellyfin itself answers; the proxy takes connections but never replies.\n"
        "✓ Checking all home services\n"
        "✓ Checking containers (traefik)\n"
        "✅ Done in 16 s, answer below", t='20:05'),
    msg("Jellyfin itself is fine, but the reverse proxy in front of it is stuck.\n\n"
        "- Jellyfin answers on its own address in 40 ms, and its container is healthy.\n"
        "- Every site through the proxy (Jellyfin, Home Assistant, the photo app) accepts the "
        "connection and then never answers. The proxy container still shows as running.\n\n"
        "That breaks all the *.home sites at once. Restarting the traefik container usually "
        "fixes it. I can't restart things myself.", t='20:06'),
    msg("⚠️ ratingguard has been unhealthy for over 60 minutes.\n\n• Anthropic API key rejected (401)"
        "\n\nI won't repeat this; I'll tell you when it recovers.", t='21:14'),
],
}

with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get('CHROME') or None)
    pg = b.new_page(viewport={'width': 440, 'height': 400}, device_scale_factor=2)
    for name, parts in SCENES.items():
        pg.set_content(page(parts))
        pg.locator('body').screenshot(path=f'{OUT}/{name}.png')
        print(name)
    b.close()
