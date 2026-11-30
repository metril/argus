import { describe, expect, it } from 'vitest';
import type { Call, SiteSwitches, SwitchKind } from '../lib/api';
import { applyToggle, needsPut, planToggle, sourceNote, switchHost, type SwitchWriter } from '../lib/switches';

describe('planToggle', () => {
  it('writes the wanted state when the host has no entry of its own', () => {
    expect(planToggle({ explicit: null }, true)).toEqual({ op: 'put', on: true });
    expect(planToggle({ explicit: undefined }, false)).toEqual({ op: 'put', on: false });
  });
  it('removes the host\'s own entry first, whatever it says and whatever is wanted', () => {
    for (const explicit of [true, false]) for (const want of [true, false]) expect(planToggle({ explicit }, want)).toEqual({ op: 'delete' });
  });
  it('needs an entry of its own after a delete only when the inherited state is not the wanted one', () => {
    expect(needsPut({ on: true }, true)).toBe(false);
    expect(needsPut({ on: false }, false)).toBe(false);
    expect(needsPut({ on: false }, true)).toBe(true);
    expect(needsPut({ on: true }, false)).toBe(true);
  });
});

/** A fake server for one switch: the host's own entry and what its parents say. */
function server(own: boolean | null, inherited: boolean, kind: SwitchKind = 'no-scripting') {
  const log: string[] = [];
  const view = (): Call<SiteSwitches> => ({
    ok: true,
    value: { site: 'a.example', switches: [{ switch: kind, on: own ?? inherited, explicit: own, source: own !== null ? 'a.example' : inherited ? '*' : null }] },
  });
  const w: SwitchWriter = {
    put: async (_k, on) => { log.push(`PUT ${on}`); own = on; return view(); },
    del: async () => { log.push('DELETE'); own = null; return view(); },
  };
  return { w, log, state: () => ({ switch: kind, explicit: own }) };
}

describe('applyToggle keeps the table minimal', () => {
  it.each([
    // own, inherited, want, writes
    [null, false, true, ['PUT true']],
    [null, true, false, ['PUT false']],
    [true, false, false, ['DELETE']], // inherited already off: drop the entry
    [false, true, true, ['DELETE']],
    [true, true, false, ['DELETE', 'PUT false']], // an explicit off overrides the inherited on
    [false, false, true, ['DELETE', 'PUT true']],
  ] as const)('own %s, inherited %s, want %s', async (own, inherited, want, writes) => {
    const s = server(own, inherited);
    const r = await applyToggle(s.w, s.state(), want);
    expect(s.log).toEqual(writes);
    expect(r.ok && r.value.switches[0]!.on).toBe(want);
  });
  it('stops at a failed delete', async () => {
    const w: SwitchWriter = { put: async () => { throw new Error('no put'); }, del: async () => ({ ok: false, scope: false, status: 500 }) };
    expect(await applyToggle(w, { switch: 'no-popups', explicit: true }, false)).toEqual({ ok: false, scope: false, status: 500 });
  });
});

describe('applyToggle after a removal', () => {
  it('marks a failed write after a successful delete as partial', async () => {
    const view: SiteSwitches = { site: 'h', switches: [{ switch: 'no-popups', on: true, explicit: null, source: '*', inert: null }] } as never;
    const w: SwitchWriter = { del: async () => ({ ok: true, value: view }), put: async () => ({ ok: false, scope: false, status: 500 }) };
    expect(await applyToggle(w, { switch: 'no-popups', explicit: true }, false)).toEqual({ ok: false, scope: false, status: 500, partial: true });
  });
});

describe('switchHost', () => {
  it.each([
    ['https://www.Example.com/a?b#c', 'www.example.com'],
    ['http://example.com:8080/', 'example.com'],
    ['https://example.com./', 'example.com'],
    ['https://bücher.example/', 'xn--bcher-kva.example'],
    ['http://192.168.1.20:3000/x', '192.168.1.20'],
    ['http://localhost:8000/', 'localhost'],
  ])('%s is %s', (url, host) => expect(switchHost(url)).toBe(host));
  it.each([
    'about:blank', 'chrome://settings', 'moz-extension://abc/popup.html', 'file:///tmp/a.html', 'view-source:https://example.com/',
    'https://[::1]:8080/', 'http://[2001:db8::1]/', 'ftp://example.com/', 'data:text/html,hi', 'blob:https://example.com/x', '', 'nonsense',
  ])('%s has none', (url) => expect(switchHost(url)).toBe(''));
  it('is undefined-safe', () => expect(switchHost(undefined)).toBe(''));
});

describe('sourceNote', () => {
  it('says where an inherited state comes from, and nothing when the host decides or nothing does', () => {
    expect(sourceNote({ source: 'example.com' }, 'www.example.com')).toBe('from example.com');
    expect(sourceNote({ source: '*' }, 'www.example.com')).toBe('from all sites');
    expect(sourceNote({ source: 'www.example.com' }, 'www.example.com')).toBe('');
    expect(sourceNote({ source: null }, 'x.test')).toBe('');
    expect(sourceNote({}, 'x.test')).toBe('');
  });
});
