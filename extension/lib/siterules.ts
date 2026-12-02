/** A custom rule scoped to the site; `exclusive` when it applies to this site only. */
export interface SiteRule { rule: string; exclusive: boolean }

/** The site or one of its subdomains (the proxy's rule). */
const isSite = (d: string, site: string): boolean => d === site || d.endsWith(`.${site}`);

/** `rule` without `site` in its domain list (cosmetic or `$domain=`): the rule itself when it never named it, null when no domain is left. */
export function dropSite(rule: string, site: string): string | null {
  const s = site.toLowerCase();
  const keep = (ds: string[]) => ds.filter((d) => d.startsWith('~') || !isSite(d.toLowerCase(), s));
  const left = (ds: string[]) => ds.some((d) => !d.startsWith('~'));
  const i = rule.indexOf('##');
  if (i >= 0 && /^[A-Za-z0-9.,~-]*$/.test(rule.slice(0, i))) {
    const ds = rule.slice(0, i).split(',').filter(Boolean);
    const k = keep(ds);
    if (k.length === ds.length) return rule;
    return left(k) ? `${k.join(',')}${rule.slice(i)}` : null;
  }
  const d = rule.indexOf('$');
  if (d < 0) return rule;
  const opts = rule.slice(d + 1).split(',');
  const j = opts.findIndex((o) => o.toLowerCase().startsWith('domain='));
  if (j < 0) return rule;
  const ds = opts[j]!.slice(7).split('|');
  const k = keep(ds);
  if (k.length === ds.length) return rule;
  if (!left(k)) return null;
  opts[j] = `domain=${k.join('|')}`;
  return `${rule.slice(0, d)}$${opts.join(',')}`;
}

type Post = (op: 'add' | 'remove', rule: string) => Promise<{ ok: boolean }>;

/** Replaces `old` by `next` (add first, so a failure never loses the rule); `null` just drops it. */
async function replace(post: Post, old: string, next: string | null): Promise<boolean> {
  if (next !== null && next !== old && !(await post('add', next)).ok) return false;
  return (await post('remove', old)).ok;
}

/**
 * Resets the site: exclusive rules go, shared ones (a domain list with other sites) are rewritten
 * without it. All-sites rules are never listed and never touched. Returns what could not be changed.
 */
export async function resetSite(post: Post, rules: readonly SiteRule[], site: string): Promise<SiteRule[]> {
  const left: SiteRule[] = [];
  for (const r of rules) {
    const next = r.exclusive ? null : dropSite(r.rule, site);
    if (next === r.rule) { left.push(r); continue; }
    if (!(await replace(post, r.rule, next))) left.push(r);
  }
  return left;
}

export const isThirdParty = (host: string, site: string, reg: (h: string) => string): boolean => !!site && reg(host) !== site;
