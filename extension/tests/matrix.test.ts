import { describe, expect, it } from 'vitest';
import { cellBody, cellText, cellView, groupHosts, matrixHosts, nextAction, rowLabel, splitRows, type Matrix, type MatrixRow } from '../lib/matrix';
import { registrableDomain } from '../lib/stats';

const row = (host: string, type: string, global = {}, local = {}): MatrixRow => ({ host, type, global, local });

describe('nextAction', () => {
  it('cycles block, allow, noop and back to no rule', () => {
    expect(nextAction(undefined)).toBe('block');
    expect(nextAction('block')).toBe('allow');
    expect(nextAction('allow')).toBe('noop');
    expect(nextAction('noop')).toBeNull();
  });
});

describe('cells', () => {
  it('shows an own rule, else the inherited one, else nothing', () => {
    expect(cellView({ own: 'block', effective: 'block' })).toEqual({ action: 'block', inherited: false });
    expect(cellView({ effective: 'allow', from: '*' })).toEqual({ action: 'allow', inherited: true });
    expect(cellView({})).toEqual({ action: undefined, inherited: false });
  });
  it('words for the button and the tooltip', () => {
    expect(cellText({ own: 'noop' }).short).toBe('N');
    expect(cellText({ effective: 'block', from: 'example.com' }).title).toContain('from example.com');
    expect(cellText({}).short).toBe('');
  });
  it('labels type rows and host rows', () => {
    expect(rowLabel(row('*', '3p-script'))).toBe('3rd-party scripts');
    expect(rowLabel(row('*', '*'))).toBe('All');
    expect(rowLabel(row('cdn.test', '*'))).toBe('cdn.test');
  });
});

describe('rows and hosts', () => {
  it('splits the type rows from the host rows', () => {
    const { types, hosts } = splitRows([row('*', '*'), row('*', '3p'), row('a.test', '*')]);
    expect(types.map((r) => r.type)).toEqual(['*', '3p']);
    expect(hosts.map((r) => r.host)).toEqual(['a.test']);
  });
  it('groups hosts under their registrable domain, the domain first', () => {
    const g = groupHosts(['x.b.test', 'a.test', 'b.test', 'cdn.a.test', 'www.b.test'], registrableDomain);
    expect(g).toEqual([
      { domain: 'a.test', hosts: ['a.test', 'cdn.a.test'] },
      { domain: 'b.test', hosts: ['b.test', 'www.b.test', 'x.b.test'] },
    ]);
  });
  it('asks for the page\'s third parties only, by name, at most 300', () => {
    const stats = { 'www.site.test': { blocked: 0, allowed: 9 }, 'z.ads.test': { blocked: 3, allowed: 0 }, 'a.cdn.test': { blocked: 0, allowed: 1 } };
    expect(matrixHosts(stats, 'site.test', registrableDomain)).toEqual(['a.cdn.test', 'z.ads.test']);
    expect(matrixHosts(stats, '', registrableDomain)).toEqual([]);
    const many = Object.fromEntries(Array.from({ length: 400 }, (_, i) => [`h${i}.t${i}.test`, { blocked: 0, allowed: 1 }]));
    expect(matrixHosts(many, 'site.test', registrableDomain)).toHaveLength(300);
  });
});

describe('cellBody', () => {
  const m: Matrix = { site: 'site.test', dirty: false, rows: [] };
  it('names the column by `*` or the site and omits the action to clear', () => {
    expect(cellBody(m, row('cdn.test', '*'), 'local', 'block', ['cdn.test'])).toEqual({ site: 'site.test', hosts: ['cdn.test'], src: 'site.test', dst: 'cdn.test', type: '*', action: 'block' });
    expect(cellBody(m, row('*', '3p'), 'global', null, [])).toEqual({ site: 'site.test', hosts: [], src: '*', dst: '*', type: '3p' });
  });
});
