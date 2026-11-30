import { useEffect, useRef, useState } from 'preact/hooks';
import { deleteSiteSwitch, getSiteSwitches, putSiteSwitch, type Call, type Settings, type SiteSwitches, type SwitchKind } from '../lib/api';
import { applyToggle, POPUP_SWITCHES, sourceNote } from '../lib/switches';
import { Switch } from './components';

/** Which profile the switches belong to: the one this browser's traffic is filtered with (`ext-profile`). */
export type ProfileView =
  | { k: 'loading' }
  | { k: 'ok'; id: string; name: string }
  | { k: 'unknown' }
  | { k: 'restricted' }
  | { k: 'scope' };

/** Asks the background for the device's profile; again when the sign-in changes. */
export function useDeviceProfile(settings: Settings | null, onScope: () => void): ProfileView {
  const [v, setV] = useState<ProfileView>({ k: 'loading' });
  const signed = !!settings?.token;
  useEffect(() => {
    if (!signed) { setV({ k: 'loading' }); return; }
    let alive = true;
    setV({ k: 'loading' });
    void browser.runtime.sendMessage({ type: 'ext-profile' }).then((r) => r as { ok?: boolean; profile?: string | null; name?: string | null; scope?: boolean; restricted?: boolean } | undefined, () => undefined).then((r) => {
      if (!alive) return;
      if (r?.ok && typeof r.profile === 'string') setV({ k: 'ok', id: r.profile, name: r.name ?? '' });
      else if (r && !r.ok && r.scope) { setV({ k: 'scope' }); onScope(); }
      else if (r && !r.ok && r.restricted) setV({ k: 'restricted' });
      else setV({ k: 'unknown' });
    });
    return () => { alive = false; };
  }, [settings?.argusUrl, settings?.token]);
  return v;
}

/** What the card shows. A failed change keeps the state and sets `note`. */
export type SwitchesView =
  | { k: 'loading' }
  | { k: 'ready'; s: SiteSwitches }
  | { k: 'restricted' }
  | { k: 'scope' }
  | { k: 'error' };

export interface SiteSwitchesState {
  view: SwitchesView;
  busy: boolean;
  /** Something was changed since the card was opened for this host: the page reloads when the popup closes. */
  changed: boolean;
  note: string | undefined;
  retry: () => void;
  toggle: (kind: SwitchKind, want: boolean) => void;
}

const FAIL = 'Could not change this site. Try again.';

function fromRead(r: Call<SiteSwitches>): SwitchesView {
  if (r.ok) return { k: 'ready', s: r.value };
  if (r.restricted) return { k: 'restricted' };
  if (r.scope) return { k: 'scope' };
  return { k: 'error' };
}

/** A refusal's words for the user: the server's own text for a host only the dashboard may set; the max-sites limit. */
export function failNote(r: Extract<Call<unknown>, { ok: false }>): string {
  if (r.status === 403) return 'Only the dashboard can set this.';
  if (r.status === 413) return r.message ?? 'Too many sites have switches. Remove some in the dashboard.';
  return r.message ?? FAIL;
}

/**
 * The per-site switches of one host in one profile. Everything is for this host and profile: a
 * response (read or write) that arrives after the tab moved on is dropped. `changed(host)` is told
 * after each write (the background reloads the page when the popup closes).
 */
export function useSiteSwitches(settings: Settings, host: string, profile: string | undefined, changed: (host: string) => Promise<void>, onScope: () => void): SiteSwitchesState {
  const [view, setView] = useState<SwitchesView>({ k: 'loading' });
  const [busy, setBusy] = useState(false);
  const [did, setDid] = useState(false);
  const [note, setNote] = useState<string>();
  const [n, setN] = useState(0);
  const key = useRef('');
  const writing = useRef(false);
  key.current = `${host}\n${profile}`;
  useEffect(() => {
    setView({ k: 'loading' }); setDid(false); setNote(undefined); setBusy(false);
    if (!host || profile === undefined) return;
    const ac = new AbortController();
    void getSiteSwitches(settings, host, profile, ac.signal).then((r) => {
      if (ac.signal.aborted) return;
      if (!r.ok && r.scope) onScope();
      setView(fromRead(r));
    });
    return () => ac.abort();
  }, [settings.argusUrl, settings.token, host, profile, n]);
  const toggle = async (kind: SwitchKind, want: boolean) => {
    if (writing.current || view.k !== 'ready' || profile === undefined) return;
    const mine = key.current;
    const state = view.s.switches.find((x) => x.switch === kind);
    if (!state) return;
    writing.current = true; setBusy(true); setNote(undefined);
    const r = await applyToggle({
      put: (k, on) => putSiteSwitch(settings, host, profile, k, on),
      del: (k) => deleteSiteSwitch(settings, host, profile, k),
    }, state, want);
    // The entry was removed but the write after it failed: the server's state is not what the card shows, so read it again.
    const fresh = !r.ok && 'partial' in r ? await getSiteSwitches(settings, host, profile) : undefined;
    if (r.ok || fresh?.ok) await changed(host);
    writing.current = false;
    if (key.current !== mine) return;
    setBusy(false);
    if (r.ok) { setView({ k: 'ready', s: r.value }); setDid(true); return; }
    if (fresh?.ok) { setView({ k: 'ready', s: fresh.value }); setDid(true); setNote(failNote(r)); return; }
    if (fresh && !fresh.ok) { setView(fromRead(fresh)); if (fresh.scope) onScope(); return; }
    if (r.restricted) setView({ k: 'restricted' });
    else if (r.scope) { setView({ k: 'scope' }); onScope(); }
    else setNote(failNote(r));
  };
  return { view, busy, changed: did, note, retry: () => setN((x) => x + 1), toggle: (k, w) => void toggle(k, w) };
}

const NOT_DECRYPTED = "Argus doesn't decrypt this site, so switches have no effect.";
const ARGUS_OFF = 'Argus is off for this site, so switches have no effect.';

/**
 * "Switches" for the tab's exact host: pop-ups, scripts, remote fonts, cosmetic filtering. Each shows the
 * state in force and, when a parent domain or all sites decide it, where it comes from.
 */
export function SiteSwitchesCard({ host, profile, st, inactive, dashboard, reload }: {
  host: string;
  profile: ProfileView;
  st: SiteSwitchesState;
  /** Why switches would do nothing here (not decrypted, or Argus off for the site). */
  inactive: 'bypassed' | 'off' | undefined;
  dashboard: string;
  reload: () => void;
}) {
  const { view } = st;
  const blind = profile.k === 'unknown';
  const stuck = blind || inactive !== undefined;
  const rows = POPUP_SWITCHES.map((d) => {
    const s = view.k === 'ready' ? view.s.switches.find((x) => x.switch === d.kind) : undefined;
    const from = s ? sourceNote(s, host) : '';
    return (
      <div class="swr" data-testid={`sw-${d.kind}`} key={d.kind}>
        <div class="swt">
          <span>{d.label}</span>
          {s?.inert && d.kind === 'no-popups' ? <span class="note" data-testid="sw-inert">{s.inert}</span> : from ? <span class="note" data-testid={`sw-from-${d.kind}`}>{from}</span> : <span class="note">{d.hint}</span>}
        </div>
        <Switch on={!!s?.on} label={d.label} disabled={stuck || !s || st.busy} onChange={(v) => st.toggle(d.kind, v)} />
      </div>
    );
  });
  let msg;
  if (blind) {
    msg = (
      <div class="note" role="status" data-testid="sw-unknown">
        Argus can't tell which profile this browser uses (several devices share this address). Set switches in the <a class="lnk" href={dashboard} target="_blank" rel="noopener">dashboard</a>.
      </div>
    );
  } else if (profile.k === 'restricted' || view.k === 'restricted') msg = <div class="note" role="status" data-testid="sw-restricted">Your profile doesn't allow this.</div>;
  else if (profile.k === 'scope' || view.k === 'scope') msg = <div class="note" role="status" data-testid="sw-scope">Sign in again to use switches.</div>;
  else if (view.k === 'error') msg = <div class="note" role="status" data-testid="sw-error">Could not read this site's switches. <button type="button" class="lnk" onClick={st.retry}>Retry</button></div>;
  else if (inactive) msg = <div class="note" role="status" data-testid="sw-inactive">{inactive === 'bypassed' ? NOT_DECRYPTED : ARGUS_OFF}</div>;
  const gone = profile.k === 'restricted' || profile.k === 'scope' || view.k === 'restricted' || view.k === 'scope' || view.k === 'error';
  return (
    <section class="card" data-testid="switches">
      <div class="lbl">Switches for {host}</div>
      {msg}
      {!gone && rows}
      {st.note && <div class="note" role="status" data-testid="sw-note">{st.note}</div>}
      {st.changed && (
        <div class="note" role="status" data-testid="sw-saved">
          Saved, the page reloads when you close this. <button type="button" class="lnk" data-testid="sw-reload" onClick={reload}>Reload now</button>
        </div>
      )}
    </section>
  );
}
