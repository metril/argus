import type { Call, SiteSwitches, SwitchKind, SwitchState } from './api';

/** The switches the popup offers, in uBlock Origin's order. no-csp-reports (My rules only, as in uBO) stays out. */
export const POPUP_SWITCHES: { kind: SwitchKind; label: string; hint: string }[] = [
  { kind: 'no-popups', label: 'Block pop-ups', hint: 'Close pop-ups this site opens.' },
  { kind: 'no-large-media', label: 'Block large media files', hint: 'Hold back images and media over the size limit.' },
  { kind: 'no-cosmetic-filtering', label: 'Disable cosmetic filtering', hint: 'Do not hide page elements.' },
  { kind: 'no-remote-fonts', label: 'Block remote fonts', hint: 'Do not load web fonts.' },
  { kind: 'no-scripting', label: 'Disable JavaScript', hint: "Stop this site's scripts from running." },
];

/**
 * The host the switches are keyed on: the tab's exact hostname (as in uBO; the server resolves
 * parent domains). Empty for pages without one: about:, chrome://, moz-extension:, file:,
 * view-source:, the PDF viewers, IPv6 literals (the server refuses them). `URL.hostname` is
 * already punycode and drops the port; a trailing dot is removed.
 */
export function switchHost(url?: string): string {
  let u: URL;
  try { u = new URL(url ?? ''); } catch { return ''; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
  const h = u.hostname.replace(/\.$/, '').toLowerCase();
  if (!h || h.includes(':') || h.startsWith('[')) return '';
  return h;
}

/** The first write of a toggle: a host with its own entry loses it (it inherits again); otherwise the entry is set. */
export type Step = { op: 'put'; on: boolean } | { op: 'delete' };

export function planToggle(state: Pick<SwitchState, 'explicit'>, want: boolean): Step {
  return state.explicit === null || state.explicit === undefined ? { op: 'put', on: want } : { op: 'delete' };
}

/** After a delete: does what the host now inherits differ from what the user wants? Then an own entry is needed. */
export const needsPut = (afterDelete: Pick<SwitchState, 'on'>, want: boolean): boolean => afterDelete.on !== want;

export interface SwitchWriter {
  put(kind: SwitchKind, on: boolean): Promise<Call<SiteSwitches>>;
  del(kind: SwitchKind): Promise<Call<SiteSwitches>>;
}

/**
 * Make one switch show `want` with the fewest entries (the table stays minimal, as in uBO): remove
 * the host's own entry and keep the result when the inherited value is already `want`; otherwise
 * (or when there was no entry) write `want` at the host. An explicit off can still override an
 * inherited on.
 */
export type Toggled = Call<SiteSwitches> | (Extract<Call<SiteSwitches>, { ok: false }> & { partial: true });

/** `partial`: the entry was already deleted when the write failed, so the server's state differs from what was shown. */
export async function applyToggle(w: SwitchWriter, state: Pick<SwitchState, 'switch' | 'explicit'>, want: boolean): Promise<Toggled> {
  const step = planToggle(state, want);
  if (step.op === 'put') return w.put(state.switch, step.on);
  const r = await w.del(state.switch);
  if (!r.ok) return r;
  const now = r.value.switches.find((x) => x.switch === state.switch);
  if (!now || !needsPut(now, want)) return r;
  const p = await w.put(state.switch, want);
  return p.ok ? p : { ...p, partial: true };
}

/** Where the effective state comes from, for the secondary line; empty when the host decides (or nothing does). */
export function sourceNote(st: Pick<SwitchState, 'source'>, host: string): string {
  if (!st.source || st.source === host) return '';
  return st.source === '*' ? 'from all sites' : `from ${st.source}`;
}
