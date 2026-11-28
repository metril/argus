import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const css = readFileSync(resolve(process.cwd(), 'ui/tokens.css'), 'utf8');

/** The declarations of the first block that starts with `selector {`. */
function block(selector: string): Record<string, string> {
  const i = css.indexOf(selector + '{');
  expect(i, selector).toBeGreaterThan(-1);
  const body = css.slice(i + selector.length + 1, css.indexOf('}', i));
  const out: Record<string, string> = {};
  for (const m of body.matchAll(/--([\w-]+):\s*([^;]+);/g)) out[m[1]!] = m[2]!.trim();
  return out;
}
const dark = block(':root'), light = block(':root[data-theme="light"]');

function rgb(c: string): [number, number, number, number] {
  const h = /^#([0-9a-f]{6})$/i.exec(c);
  if (h) return [parseInt(h[1]!.slice(0, 2), 16), parseInt(h[1]!.slice(2, 4), 16), parseInt(h[1]!.slice(4, 6), 16), 1];
  const m = /rgba\((\d+),(\d+),(\d+),([\d.]+)\)/.exec(c.replace(/\s/g, ''));
  if (!m) throw new Error(c);
  return [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
}
const over = (f: ReturnType<typeof rgb>, b: ReturnType<typeof rgb>): ReturnType<typeof rgb> => [0, 1, 2].map((i) => f[i]! * f[3] + b[i]! * (1 - f[3])) as never as ReturnType<typeof rgb>;
const lum = ([r, g, b]: number[]) => { const f = (v: number) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f(r!) + 0.7152 * f(g!) + 0.0722 * f(b!); };
const ratio = (a: ReturnType<typeof rgb>, b: ReturnType<typeof rgb>) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
const SURFACES = ['bg', 'surface', 'surface-2', 'surface-3'];

describe.each([['dark', dark], ['light', light]] as const)('%s palette: text tones and control borders', (_name, t) => {
  const c = (k: string) => rgb(t[k]!);
  it('every informational text token (text, text-2, text-3) reaches 4.5:1 on every surface', () => {
    for (const s of SURFACES) for (const k of ['text', 'text-2', 'text-3']) expect(ratio(c(k), c(s)), `${k} on ${s}`).toBeGreaterThanOrEqual(4.5);
  });
  it('text and text-2 stay at 4.5:1 on the hover background of buttons, selects (over surface) and segments (over surface-2)', () => {
    const pct = Number(/--hover-pct:\s*([\d.]+)%/.exec(css)![1]) / 100;
    for (const base of ['surface', 'surface-2'] as const) {
      const hov = over([...c('text').slice(0, 3), pct] as never, c(base));
      for (const k of ['text', 'text-2']) expect(ratio(c(k), hov), `${k} on hover over ${base}`).toBeGreaterThanOrEqual(4.5);
    }
  });
  it('text-3 is the same colour as text-2', () => {
    expect(t['text-3']).toBe(t['text-2']);
  });
  it('the off token (disabled controls, placeholders, carets) and control borders reach 3:1 on every surface', () => {
    for (const s of SURFACES) for (const k of ['text-off', 'ctl']) expect(ratio(c(k), c(s)), `${k} on ${s}`).toBeGreaterThanOrEqual(3);
  });
  it('status colours reach 4.5:1 as text on their tinted fills', () => {
    for (const k of ['allow', 'block', 'pass', 'error', 'accent']) {
      const soft = k === 'accent' ? 'accent-soft' : `${k}-soft`;
      for (const s of ['surface', 'surface-2']) expect(ratio(c(k), over(c(soft), c(s))), `${k} on ${soft}/${s}`).toBeGreaterThanOrEqual(4.5);
    }
  });
  it('the accent button text is readable on the accent fill', () => {
    expect(ratio(c('accent-ink'), c('accent'))).toBeGreaterThanOrEqual(4.5);
  });
});

describe('audited values', () => {
  it('match the audited tokens', () => {
    expect([light.text, light['text-2'], light['text-3'], light['text-off'], light.ctl]).toEqual(['#131922', '#3d4757', '#3d4757', '#6f7a8a', '#6f7a89']);
    expect([dark.text, dark['text-2'], dark['text-3'], dark['text-off'], dark.ctl]).toEqual(['#e2e7ee', '#b8c1ce', '#b8c1ce', '#7f8998', '#6b7686']);
  });
});

describe('every theme block of tokens.css agrees', () => {
  it('the light block under prefers-color-scheme and the data-theme blocks carry the same text tokens', () => {
    const tokens = (k: string) => [...css.matchAll(new RegExp(`--${k}:\\s*([^;]+);`, 'g'))].map((m) => m[1]!.trim());
    expect(tokens('text-3').sort()).toEqual([dark['text-2'], dark['text-2'], light['text-2'], light['text-2']].sort());
    expect(tokens('text-off').sort()).toEqual([dark['text-off'], dark['text-off'], light['text-off'], light['text-off']].sort());
  });
});

describe('the icon + text unit', () => {
  it('is one shared rule with the fixed sizes, gaps and offsets', () => {
    const rule = (sel: string) => { const i = css.indexOf(sel + '{'); expect(i, sel).toBeGreaterThan(-1); return css.slice(i + sel.length + 1, css.indexOf('}', i)); };
    expect(rule('.it')).toContain('align-items:flex-start');
    expect(rule('.it')).toContain('line-height:1.45');
    expect(rule('.it>svg')).toMatch(/width:14px;height:14px;margin-top:2px/);
    expect(rule('.it.md>svg')).toMatch(/width:16px;height:16px;margin-top:1px/);
    expect(rule('.it.md')).toContain('gap:8px');
    expect(rule('.it.tr')).toContain('gap:4px');
  });
});
