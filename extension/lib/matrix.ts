/** The dynamic filtering matrix of the popup (uBlock Origin's): types and hosts, a global and a local column. */
export type DynAction = 'block' | 'allow' | 'noop';

/** One cell: the rule set at exactly this cell, and the rule in force (an inherited one included). */
export interface MatrixCell { own?: DynAction; effective?: DynAction; from?: string }

/** A destination host row (`type` is `*`) or a type row (`host` is `*`). */
export interface MatrixRow { host: string; type: string; global: MatrixCell; local: MatrixCell }

export interface Matrix { site: string; dirty: boolean; rows: MatrixRow[] }

export type Column = 'global' | 'local';

/** Most host rows asked for (the server's limit). */
export const MAX_HOSTS = 300;

const LABELS: Record<string, string> = {
  '*': 'All',
  '3p': '3rd-party',
  image: 'Images',
  '3p-script': '3rd-party scripts',
  '3p-frame': '3rd-party frames',
  'inline-script': 'Inline scripts',
  '1p-script': '1st-party scripts',
};

export const rowLabel = (r: MatrixRow): string => (r.host === '*' ? LABELS[r.type] ?? r.type : r.host);

/** A click on a cell: none, then block, allow, noop, and back to none (the cell is cleared). */
export function nextAction(own: DynAction | undefined): DynAction | null {
  switch (own) {
    case undefined: return 'block';
    case 'block': return 'allow';
    case 'allow': return 'noop';
    default: return null;
  }
}

/** What a cell shows: the action, and whether it is its own or inherited from another cell. */
export function cellView(c: MatrixCell): { action: DynAction | undefined; inherited: boolean } {
  if (c.own) return { action: c.own, inherited: false };
  return { action: c.effective, inherited: c.effective !== undefined };
}

/** The text for a cell's button and its tooltip. */
export function cellText(c: MatrixCell): { short: string; title: string } {
  const v = cellView(c);
  if (!v.action) return { short: '', title: 'No rule: click to block' };
  const title = v.inherited ? `${v.action} (from ${c.from ?? '*'}): click to set a rule here` : `${v.action}: click to change`;
  return { short: v.action === 'block' ? 'B' : v.action === 'allow' ? 'A' : 'N', title };
}

/** The type rows first, in the server's order, then the host rows; hosts grouped by registrable domain. */
export function splitRows(rows: readonly MatrixRow[]): { types: MatrixRow[]; hosts: MatrixRow[] } {
  return { types: rows.filter((r) => r.host === '*'), hosts: rows.filter((r) => r.host !== '*') };
}

/** Hosts grouped by registrable domain: the domain's group sorted by name, the domain itself first. */
export function groupHosts(hosts: readonly string[], reg: (h: string) => string): { domain: string; hosts: string[] }[] {
  const by = new Map<string, string[]>();
  for (const h of hosts) {
    const d = reg(h) || h;
    by.set(d, [...(by.get(d) ?? []), h]);
  }
  return [...by.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([domain, hs]) => ({ domain, hosts: hs.sort((a, b) => (a === domain ? -1 : b === domain ? 1 : a.localeCompare(b))) }));
}

/** The hosts to ask for: the page's third parties by name (a stable list while counts change), at most the server's limit. */
export function matrixHosts(stats: Record<string, { blocked: number; allowed: number }>, site: string, reg: (h: string) => string): string[] {
  return Object.entries(stats)
    .filter(([h]) => !!site && reg(h) !== site)
    .sort((a, b) => a[0].localeCompare(b[0]))
    .slice(0, MAX_HOSTS)
    .map(([h]) => h);
}

/** The body of a cell change for the row in the column. */
export function cellBody(m: Matrix, row: MatrixRow, col: Column, action: DynAction | null, hosts: readonly string[]) {
  return { site: m.site, hosts: [...hosts], src: col === 'global' ? '*' : m.site, dst: row.host, type: row.type, ...(action ? { action } : {}) };
}
