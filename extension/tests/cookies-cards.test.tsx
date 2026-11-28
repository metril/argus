import { afterEach, describe, expect, it, vi } from 'vitest';
import { render } from 'preact';
import { act } from 'preact/test-utils';
import { createRef } from 'preact';
import { CookieTable } from '../ui/cookies/Table';
import type { Row } from '../ui/cookies/model';

const mk = (i: number): Row => ({
  key: `k${i}`,
  c: { storeId: '0', firstPartyDomain: '', domain: `h${i}.example.org`, hostOnly: true, path: '/', name: `c${i}`, value: 'v', secure: i % 2 === 0, httpOnly: false, sameSite: 'unspecified', session: true, isProtected: false } as unknown as Row['c'],
});

let root: HTMLElement | undefined;
afterEach(() => { root?.remove(); root = undefined; vi.unstubAllGlobals(); });

/** Narrow viewport: cards below 640px, rows of different heights (flagged ones are taller) as a layout engine could report them. */
function mount(n: number, heightOf: (el: HTMLElement) => number) {
  vi.stubGlobal('matchMedia', (q: string) => ({ matches: q.includes('max-width:640px'), addEventListener() {}, removeEventListener() {} }));
  const proto = HTMLElement.prototype;
  const orig = proto.getBoundingClientRect;
  vi.spyOn(proto, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
    if (this.matches?.('tr[data-row]')) return { top: 0, bottom: heightOf(this), height: heightOf(this), left: 0, right: 390, width: 390, x: 0, y: 0, toJSON() {} } as DOMRect;
    return orig.call(this);
  });
  root = document.createElement('div'); document.body.append(root);
  const scroller = createRef<HTMLElement>();
  const rows = Array.from({ length: n }, (_, i) => mk(i));
  act(() => { render(<div ref={scroller as never}><CookieTable rows={rows} page="" showSource={false} selected={new Set()} revealed={new Set()} scroller={scroller} onOpen={() => {}} onToggle={() => {}} onToggleAll={() => {}} onReveal={() => {}} /></div>, root!); });
  return root;
}

describe('cookie cards below 640px', () => {
  it('every rendered card has a Flags cell, flagged or not, so all cards share one height', () => {
    const r = mount(40, () => 100);
    const rows = [...r.querySelectorAll('tr[data-row]')];
    expect(rows.length).toBeGreaterThan(5);
    expect(rows.every((t) => t.querySelector('td.flg[data-label=Flags]'))).toBe(true);
    // both kinds are present: with and without pills
    expect(rows.some((t) => t.querySelector('td.flg .pill'))).toBe(true);
    expect(rows.some((t) => !t.querySelector('td.flg .pill'))).toBe(true);
  });

  it('sizes the spacers from the mean height of the rendered rows, even when they differ', () => {
    // heights alternate 90 / 110 by index: the mean (100) must be used, not the first row's (90)
    const r = mount(500, (el) => (Number(el.getAttribute('data-row')) % 2 === 0 ? 90 : 110));
    const rendered = r.querySelectorAll('tr[data-row]').length;
    const tail = r.querySelector<HTMLElement>('tr.spacer:last-child')!;
    expect(rendered).toBeGreaterThan(0);
    expect(parseFloat(tail.style.height)).toBeCloseTo((500 - rendered) * 100, -1);
  });
});
