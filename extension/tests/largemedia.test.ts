import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { LargeMedia, heldCount, type MediaBridge } from '../lib/largemedia';
import { LM_MSG, LM_SCRIPT_FILE } from '../lib/largemedia-page';
import { classify } from '../lib/stats';
import { POPUP_SWITCHES } from '../lib/switches';

const OWN = 'ext-id';
const BASE = 'chrome-extension://ext-id/';

function make(opts: { frames?: string[]; allow?: { ok: boolean; bound: boolean } | null; tabUrl?: string } = {}) {
  const sent: { id: number; msg: any; frameId?: number }[] = [];
  const bridge = {
    allowMedia: vi.fn(async () => (opts.allow === undefined ? { ok: true, bound: true } : opts.allow)),
    revokeMedia: vi.fn(),
  } satisfies MediaBridge;
  const scripting = { executeScript: vi.fn(async () => []) };
  const tabs = {
    get: vi.fn(async () => ({ url: opts.tabUrl ?? 'https://a.test/page' })),
    sendMessage: vi.fn(async (id: number, msg: unknown, o?: { frameId: number }) => { sent.push({ id, msg, frameId: o?.frameId } as never); }),
  };
  const lm = new LargeMedia({ tabs, scripting, bridge, ownId: OWN, base: BASE, frames: async () => opts.frames ?? [] });
  return { lm, bridge, scripting, tabs, sent };
}

describe('LargeMedia (background)', () => {
  it('injects the script once per page and tells it the held-back URLs without their query', async () => {
    const { lm, scripting, sent } = make();
    await lm.onHeld(4, ['https://cdn.test/a.mp4?x=1#f'], 0);
    await lm.onHeld(4, ['https://cdn.test/b.png'], 0);
    expect(scripting.executeScript).toHaveBeenCalledTimes(1);
    expect(scripting.executeScript).toHaveBeenCalledWith({ target: { tabId: 4, frameIds: [0] }, files: [LM_SCRIPT_FILE] });
    expect(sent.map((s) => s.msg.urls)).toEqual([['https://cdn.test/a.mp4'], ['https://cdn.test/a.mp4', 'https://cdn.test/b.png']]);
    // the same URL again says nothing new
    await lm.onHeld(4, ['https://cdn.test/b.png?y=2'], 0);
    expect(sent).toHaveLength(2);
  });
  it('injects again after the tab loads a new page, and forgets what was held back', async () => {
    const { lm, scripting, sent } = make();
    await lm.onHeld(4, ['https://cdn.test/a.mp4'], 0);
    await lm.onCommitted(4, 'https://a.test/next');
    await lm.onHeld(4, ['https://cdn.test/c.mp4'], 0);
    expect(scripting.executeScript).toHaveBeenCalledTimes(2);
    expect(sent.at(-1)!.msg.urls).toEqual(['https://cdn.test/c.mp4']);
  });
  it('ignores tabs that are not tabs and keeps going when the page cannot be scripted', async () => {
    const { lm, scripting } = make();
    await lm.onHeld(-1, ['https://x/y.png']);
    await lm.onHeld(4, []);
    expect(scripting.executeScript).not.toHaveBeenCalled();
    scripting.executeScript.mockRejectedValueOnce(new Error('restricted'));
    await expect(lm.onHeld(4, ['https://x/y.png'])).resolves.toBeUndefined();
  });
  it('injects only into the frame that held media back, and again when that frame loads a new document', async () => {
    const { lm, scripting, sent } = make();
    await lm.onHeld(4, ['https://cdn.test/a.mp4'], 7);
    await lm.onHeld(4, ['https://cdn.test/b.mp4'], 9);
    expect((scripting.executeScript.mock.calls as any[][]).map((c) => c[0].target)).toEqual([{ tabId: 4, frameIds: [7] }, { tabId: 4, frameIds: [9] }]);
    expect(sent.map((s) => [s.frameId, s.msg.urls])).toEqual([[7, ['https://cdn.test/a.mp4']], [9, ['https://cdn.test/b.mp4']]]);
    lm.onFrameCommitted(4, 7);
    await lm.onHeld(4, ['https://cdn.test/c.mp4'], 7);
    expect(scripting.executeScript).toHaveBeenCalledTimes(3);
    // a frame that is not known: every frame
    await lm.onHeld(4, ['https://cdn.test/d.mp4']);
    expect((scripting.executeScript.mock.calls as any[][]).at(-1)![0].target).toEqual({ tabId: 4, allFrames: true });
  });
  it('only a row of the proxy\'s log starts the script, and only one of this switch: a forged x-adblock header has no way in', async () => {
    const { lm, scripting } = make();
    await lm.onRows([
      { tabId: 4, frameId: 0, url: 'https://cdn.test/a.png', rule: '||cdn.test^' },
      { tabId: 4, frameId: 0, url: 'https://cdn.test/b.png', rule: null },
      { tabId: -1, url: 'https://cdn.test/c.png', rule: 'no-large-media: a.test true' },
    ]);
    expect(scripting.executeScript).not.toHaveBeenCalled();
    await lm.onRows([{ tabId: 4, frameId: 3, url: 'https://cdn.test/d.png', rule: 'no-large-media: a.test true' }]);
    expect(scripting.executeScript).toHaveBeenCalledTimes(1);
    // the background starts it from log rows only, never from a response header the page's server sent
    const bg = readFileSync(resolve(process.cwd(), 'entrypoints/background.ts'), 'utf8');
    expect(bg).not.toMatch(/largeMedia\.onHeld/);
    expect(bg).not.toMatch(/isHeld/);
  });
  it('an in-page click lets the frame\'s page through for one window; only from this extension\'s content script in a tab', async () => {
    const { lm, bridge } = make();
    expect(await lm.handle({ [LM_MSG]: 'allow' }, { id: OWN, url: 'https://a.test/page#x', tab: { id: 4 } })).toEqual({ ok: true });
    expect(bridge.allowMedia).toHaveBeenCalledWith('https://a.test/page', false);
    expect(lm.handle({ [LM_MSG]: 'allow' }, { id: 'other', url: 'https://a.test/', tab: { id: 4 } })).toBeUndefined();
    expect(lm.handle({ [LM_MSG]: 'allow' }, { id: OWN, url: 'https://a.test/' })).toBeUndefined();
    expect(lm.handle({ [LM_MSG]: 'allow' }, { id: OWN, tab: { id: 4 } })).toBeUndefined();
    expect(await lm.handle({ [LM_MSG]: 'allow' }, { id: OWN, url: 'about:blank', tab: { id: 4 } })).toEqual({ ok: false });
  });
  it('the click is judged by the sender\'s real URL, not the one the message names', async () => {
    const { lm, bridge } = make();
    await lm.handle({ [LM_MSG]: 'allow', url: 'https://victim.test/' }, { id: OWN, url: 'https://evil.test/p', tab: { id: 4 } });
    expect(bridge.allowMedia).toHaveBeenCalledTimes(1);
    expect(bridge.allowMedia).toHaveBeenCalledWith('https://evil.test/p', false);
  });
  it('a refused or unanswered click is not ok', async () => {
    const { lm } = make({ allow: null });
    expect(await lm.handle({ [LM_MSG]: 'allow' }, { id: OWN, url: 'https://a.test/', tab: { id: 4 } })).toEqual({ ok: false });
  });
  it('"Load all" allows the tab\'s page and every frame, tells the page to load, and lasts until the tab leaves the site', async () => {
    const { lm, bridge, sent } = make({ frames: ['https://a.test/page', 'https://ads.test/f', 'about:blank'] });
    const popup = { id: OWN, url: `${BASE}popup.html` };
    expect(await lm.handle({ type: 'lm-all', tabId: 4 }, popup)).toEqual({ ok: true, bound: true });
    expect(bridge.allowMedia.mock.calls).toEqual([['https://a.test/page', true], ['https://ads.test/f', true]]);
    expect(sent.at(-1)!.msg).toEqual({ [LM_MSG]: 'reload-all' });
    expect(lm.all(4)).toBe(true);
    // another page of the same site: still on
    await lm.onUrl(4, 'https://a.test/other');
    expect(bridge.revokeMedia).not.toHaveBeenCalled();
    expect(lm.all(4)).toBe(true);
    // the tab goes to another site: taken back for every page it was given for
    await lm.onUrl(4, 'https://b.test/');
    expect(bridge.revokeMedia.mock.calls).toEqual([['https://a.test/page'], ['https://ads.test/f']]);
    expect(lm.all(4)).toBe(false);
  });
  it('closing the tab takes "Load all" back too, and nothing is revoked when it was never on', async () => {
    const { lm, bridge } = make();
    lm.onRemoved(9);
    expect(bridge.revokeMedia).not.toHaveBeenCalled();
    await lm.handle({ type: 'lm-all', tabId: 4 }, { id: OWN, url: `${BASE}popup.html` });
    lm.onRemoved(4);
    expect(bridge.revokeMedia).toHaveBeenCalledWith('https://a.test/page');
  });
  it('"Load all" is only for the extension\'s own pages, and fails (revoking what it did) when the proxy does not answer', async () => {
    const { lm, bridge } = make();
    expect(lm.handle({ type: 'lm-all', tabId: 4 }, { id: OWN, url: 'https://evil.test/' })).toBeUndefined();
    expect(lm.handle({ type: 'lm-all', tabId: 4 }, { id: 'other', url: `${BASE}popup.html` })).toBeUndefined();
    const down = make({ allow: null });
    expect(await down.lm.handle({ type: 'lm-all', tabId: 4 }, { id: OWN, url: `${BASE}popup.html` })).toEqual({ ok: false });
    expect(down.lm.all(4)).toBe(false);
    expect(bridge.allowMedia).not.toHaveBeenCalled();
  });
  it('a page without a host cannot be loaded all', async () => {
    const { lm } = make({ tabUrl: 'about:blank' });
    expect(await lm.handle({ type: 'lm-all', tabId: 4 }, { id: OWN, url: `${BASE}popup.html` })).toEqual({ ok: false });
  });
  it('going to another site while "Load all" runs, then coming back, does not bring the allowance back', async () => {
    const { lm } = make();
    await lm.handle({ type: 'lm-all', tabId: 4 }, { id: OWN, url: `${BASE}popup.html` });
    await lm.onCommitted(4, 'https://b.test/');
    await lm.onCommitted(4, 'https://a.test/');
    expect(lm.all(4)).toBe(false);
  });
});

describe('the popup and the page stats', () => {
  it('an x-adblock: large-media answer counts as a block in the page stats', () => {
    expect(classify([{ name: 'X-Adblock', value: 'large-media' }])).toBe('blocked');
  });
  it('the popup offers no-large-media second, in uBO\'s order', () => {
    expect(POPUP_SWITCHES.map((s) => s.kind)).toEqual(['no-popups', 'no-large-media', 'no-cosmetic-filtering', 'no-remote-fonts', 'no-scripting']);
  });
});

describe('heldCount', () => {
  const row = (seq: number, url: string, rule: string | null) => ({ seq, url, rule });
  it('counts files of the switch after the page started, once each', () => {
    const rows = [
      row(1, 'https://c.test/old.png', 'no-large-media: a.test true'),
      row(5, 'https://c.test/a.mp4', 'no-large-media: a.test true'),
      row(6, 'https://c.test/a.mp4', 'no-large-media: a.test true'),
      row(7, 'https://c.test/b.png?x=1', 'no-large-media: a.test true'),
      row(8, 'https://c.test/b.png?x=2', 'no-large-media: a.test true'),
      row(9, 'https://c.test/ad.js', '||c.test^'),
      row(10, 'https://c.test/ok.png', null),
    ];
    expect(heldCount(rows, 2)).toBe(2);
    expect(heldCount(rows, 0)).toBe(3);
    expect(heldCount(rows, 10)).toBe(0);
  });
});
