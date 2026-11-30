import type { PopCheck, PopNav, PopOutcome, PopWhy } from './bridge';
import { CLICK_WINDOW_MS, type ClickGuard } from './popguard';

/**
 * Closes the tabs of pop-ups and pop-unders that a proxy rule blocks (`$popup`, `$popunder`).
 * The proxy decides (`popcheck` -> `popverdict`); this class only watches tab events and applies
 * a verdict when every local safety rule still holds. Memory only: a restart forgets everything,
 * and nothing closes without a fresh `close: true`.
 */
/** Like uBO: ten seconds, restarted whenever the URL of either tab of the pair changes (a hash change counts; a title or status change does not). */
export const MAX_AGE_MS = 10_000;
/** Argus addition: the pair is forgotten this long after creation, whatever happens. */
export const HARD_CAP_MS = 60_000;

/** How a top-frame navigation happened, from `webNavigation.onCommitted` (Chrome and Firefox alike). */
export function navKind(transitionType?: string, qualifiers?: string[]): PopNav {
  const q = qualifiers ?? [];
  if (q.includes('forward_back')) return 'history';
  if (transitionType === 'reload') return 'reload';
  if (['typed', 'generated', 'keyword', 'keyword_generated', 'auto_bookmark'].includes(transitionType ?? '') || q.includes('from_address_bar')) return 'typed';
  if (transitionType === 'link' || transitionType === 'form_submit' || q.includes('client_redirect')) return 'link';
  return 'other';
}
export interface PopBridge {
  status(): { connected: boolean };
  reportPopup(target: string, sourceTabId: number, clicked?: boolean): Promise<void>;
  popcheck(m: PopCheck): Promise<{ id: number; close: boolean; unknown?: boolean } | null>;
  popclosed(id: number, outcome: PopOutcome, why?: PopWhy): void;
}

interface Candidate {
  id: number;
  openerId: number;
  /** The opener's top URL when the tab was created. */
  openerWas: string;
  /** The URL the new tab was opened with. */
  openedUrl: string;
  created: number;
  /** Last URL change of either tab; the 10 s window counts from here. */
  touched: number;
  tUrl: string;
  oUrl: string;
  /** The opener had the guard when the tab was created. */
  guardedAtCreate: boolean;
  /** The guard's epoch when the tab was created. */
  guardEpoch: number;
  /** The opener URL (no fragment) for which a click was seen: stays clicked while it is unchanged. */
  clickedOpener?: string;
  /** How the opener's navigation happened (pop-under). */
  nav: PopNav;
  cookieStoreId?: string;
  incognito: boolean;
  /** The opener navigated after the tab was created. */
  popunder: boolean;
  closed: boolean;
  /** URLs already sent for a verdict (kind + target + opener). */
  asked: Set<string>;
  /** Kinds the proxy could not judge yet (its profile for this browser was not known): asked again on `retry()`. */
  waiting: Set<'popup' | 'popunder'>;
}

const http = (u: unknown): u is string => typeof u === 'string' && /^https?:/i.test(u);
const noFrag = (u: string) => u.replace(/#.*$/, '');

export class PopupWatch {
  private cands = new Map<number, Candidate>();
  /** First URL of each recent top-frame navigation per tab (before any redirect), for the click test. */
  private starts = new Map<number, { url: string; at: number }[]>();

  constructor(private d: {
    browser: any;
    bridge: PopBridge;
    guard: ClickGuard;
    now?: () => number;
    /** A tab was closed or blanked; `survivor` is the tab that stays. */
    onClosed?: (survivor: number) => void;
  }) {}

  private now() { return (this.d.now ?? (() => performance.now()))(); }

  /** `webNavigation.onCreatedNavigationTarget`. */
  async onCreated(d: { tabId: number; sourceTabId: number; url?: string }): Promise<void> {
    if (d.sourceTabId < 0 || d.tabId < 0) return;
    // A link the user pressed (or a form, or a link hidden in a shadow root) is not a pop-up: the proxy must not block its document.
    if (d.url) void this.d.bridge.reportPopup(d.url, d.sourceTabId, this.d.guard.clicked(d.sourceTabId, d.url, this.now()));
    const br = this.d.browser;
    try {
      let openerUrl: string | undefined;
      try { openerUrl = (await br.webNavigation?.getFrame?.({ tabId: d.sourceTabId, frameId: 0 }))?.url; } catch { /* fall back */ }
      const [o, t] = await Promise.all([br.tabs.get(d.sourceTabId), br.tabs.get(d.tabId)]);
      openerUrl = http(openerUrl) ? openerUrl : o?.url;
      if (!http(openerUrl)) return;
      if ((o?.cookieStoreId ?? '') !== (t?.cookieStoreId ?? '') || !!o?.incognito !== !!t?.incognito) return;
      this.cands.set(d.tabId, {
        id: d.tabId, openerId: d.sourceTabId, openerWas: openerUrl, openedUrl: d.url ?? '', created: this.now(), touched: this.now(), tUrl: '', oUrl: openerUrl, guardedAtCreate: this.d.guard.has(d.sourceTabId), guardEpoch: this.d.guard.epoch, nav: 'other',
        cookieStoreId: t?.cookieStoreId, incognito: !!t?.incognito, popunder: false, closed: false, asked: new Set(), waiting: new Set(),
      });
    } catch { /* tab gone */ }
  }

  /** `webNavigation.onBeforeNavigate`: a pop-up that began as about:blank reports its real URL. */
  onBeforeNavigate(d: { tabId: number; frameId: number; url: string }): void {
    if (d.frameId === 0 && http(d.url)) {
      const at = this.now();
      this.starts.set(d.tabId, [...(this.starts.get(d.tabId) ?? []).filter((s) => at - s.at <= HARD_CAP_MS), { url: d.url, at }].slice(-8));
    }
    const c = this.cands.get(d.tabId);
    if (!c || d.frameId !== 0 || !http(d.url)) return;
    void this.d.bridge.reportPopup(d.url, c.openerId, this.d.guard.clicked(c.openerId, d.url, c.created) || this.clickedIn(c, c.id, d.url));
  }

  /** `webNavigation.onCommitted`. */
  async onCommitted(d: { tabId: number; frameId: number; url: string; transitionType?: string; transitionQualifiers?: string[] }): Promise<void> {
    if (d.frameId !== 0) return;
    this.expire();
    this.urlChanged(d.tabId, d.url);
    const own = this.cands.get(d.tabId);
    const kind = navKind(d.transitionType, d.transitionQualifiers);
    if (own && http(d.url)) {
      // The user's own address-bar entry, reload or back/forward in the new tab is not a pop-up.
      if (kind !== 'typed' && kind !== 'reload' && kind !== 'history') await this.check(own, 'popup');
      // The opener already moved on: this content tab is what the pop-under test was waiting for.
      if (own.popunder) await this.check(own, 'popunder');
    }
    if (!http(d.url)) return;
    for (const c of [...this.cands.values()]) {
      if (c.openerId !== d.tabId || c.closed) continue;
      c.popunder = true;
      c.nav = kind;
      await this.check(c, 'popunder');
    }
  }

  /** The proxy knows the session's profile now: ask again what it could not judge before. */
  async retry(): Promise<void> {
    for (const c of [...this.cands.values()]) {
      if (c.closed) continue;
      for (const kind of [...c.waiting]) await this.check(c, kind);
    }
  }

  /** `tabs.onUpdated` / `onHistoryStateUpdated` / `onReferenceFragmentUpdated`: only a URL keeps the pair alive. */
  onUpdated(tabId: number, url?: string): void { if (typeof url === 'string') this.urlChanged(tabId, url); }

  private urlChanged(tabId: number, url: string) {
    const t = this.now();
    for (const c of this.cands.values()) {
      if (c.id === tabId && c.tUrl !== url) { c.tUrl = url; c.touched = t; }
      if (c.openerId === tabId && c.oUrl !== url) { c.oUrl = url; c.touched = t; }
    }
  }

  private alive(c: Candidate): boolean {
    const t = this.now();
    return t - c.touched <= MAX_AGE_MS && t - c.created <= HARD_CAP_MS;
  }

  forget(tabId: number): void {
    this.cands.delete(tabId);
    this.starts.delete(tabId);
    for (const [id, c] of this.cands) if (c.openerId === tabId) this.cands.delete(id);
  }

  private expire() {
    for (const [id, c] of this.cands) if (!this.alive(c)) this.cands.delete(id);
  }

  private async check(c: Candidate, kind: 'popup' | 'popunder'): Promise<void> {
    if (c.closed || !this.alive(c)) return;
    const br = this.d.browser;
    let t: any, o: any;
    try { [t, o] = await Promise.all([br.tabs.get(c.id), br.tabs.get(c.openerId)]); } catch { return; }
    if (!http(t?.url) || !http(o?.url)) return;
    const target: string = t.url;
    const opener: string = o.url;
    if (kind === 'popunder' && noFrag(opener) === noFrag(c.openerWas)) return;
    const key = `${kind}|${noFrag(target)}|${noFrag(opener)}`;
    if (c.asked.has(key)) return;
    c.asked.add(key);
    const g = this.d.guard;
    // A popup is judged against the link the user pressed (in the opener, or inside the new tab itself); a pop-under against where the opener went.
    // Once clicked, the pair stays clicked while the opener's URL is unchanged; a new opener URL needs its own click.
    let clicked = c.clickedOpener === noFrag(opener);
    if (!clicked) {
      const viaOpener = kind === 'popup'
        ? g.clicked(c.openerId, target, c.created) || (c.openedUrl !== '' && g.clicked(c.openerId, c.openedUrl, c.created))
        : this.clickedIn(c, c.openerId, opener);
      if (viaOpener) c.clickedOpener = noFrag(opener);
      clicked = viaOpener || (kind === 'popup' && this.clickedIn(c, c.id, target));
    }
    // After a disconnect only a re-established guard counts (a fresh hello for the document); otherwise keep the tab.
    const guarded = kind === 'popup' ? g.has(c.openerId) : c.guardedAtCreate && (c.guardEpoch === g.epoch || g.has(c.openerId));
    const nav = c.nav;
    const msg: PopCheck = { kind, target: noFrag(target), opener: noFrag(opener), ...(kind === 'popunder' ? { opener_was: noFrag(c.openerWas), nav } : {}), ...(clicked ? { clicked: true } : {}), guarded };
    const v = await this.d.bridge.popcheck(msg);
    // No answer, or "not known yet": the question is not answered, so it may be asked again.
    if (!v || v.unknown) {
      c.asked.delete(key);
      if (v) c.waiting.add(kind);
      return;
    }
    c.waiting.delete(kind);
    // A local refusal is reported whatever the verdict was; the proxy logs it only for a rule it matched.
    const why = this.refusal(kind, { clicked, guarded, nav });
    if (why) { this.d.bridge.popclosed(v.id, 'kept', why); return; }
    if (!v.close) return;
    await this.apply(c, kind, v.id, noFrag(target), noFrag(opener), { clicked, guarded, nav });
  }

  /**
   * A navigation of `tabId` counts as clicked when the opener's final URL, or the first URL of any of its
   * navigations since just before the tab opened (a redirector link: the first URL is the href the
   * user pressed), equals a link pressed in the opener. A click anywhere else, or on a link whose
   * handler sends the tab to a different address, does not count: a pop-under script navigates the
   * opener to its own URL, never to the href of the link that carried the click.
   */
  private clickedIn(c: Candidate, tabId: number, finalUrl: string): boolean {
    const g = this.d.guard;
    if (g.clicked(tabId, finalUrl, c.created)) return true;
    return (this.starts.get(tabId) ?? []).some((s) => s.at >= c.created - CLICK_WINDOW_MS && g.clicked(tabId, s.url, c.created));
  }
  private refusal(kind: 'popup' | 'popunder', f: { clicked: boolean; guarded: boolean; nav: PopNav }): PopWhy | undefined {
    if (f.clicked) return 'clicked';
    if (!f.guarded) return 'unguarded';
    if (kind === 'popunder' && f.nav !== 'link' && f.nav !== 'other') return 'user';
    return undefined;
  }

  private async apply(c: Candidate, kind: 'popup' | 'popunder', id: number, target: string, opener: string, f: { clicked: boolean; guarded: boolean; nav: PopNav }): Promise<void> {
    const br = this.d.browser;
    const keep = (why: PopWhy) => this.d.bridge.popclosed(id, 'kept', why);
    if (c.closed) return;
    if (!this.d.bridge.status().connected) return;
    if (!this.alive(c)) return keep('gone');
    const why = this.refusal(kind, f);
    if (why) return keep(why);
    // Everything below is read fresh, just before acting.
    let t: any, o: any;
    try { [t, o] = await Promise.all([br.tabs.get(c.id), br.tabs.get(c.openerId)]); } catch { return keep('gone'); }
    if (!t || !o) return keep('gone');
    if (!http(t.url) || !http(o.url) || noFrag(t.url) !== target || noFrag(o.url) !== opener) return keep('moved');
    if ((t.cookieStoreId ?? '') !== (o.cookieStoreId ?? '') || !!t.incognito !== !!o.incognito) return keep('moved');
    const victim = kind === 'popup' ? t : o;
    const survivor = kind === 'popup' ? o : t;
    let last = false;
    try {
      const w = await br.windows?.get?.(victim.windowId, { populate: true });
      last = w?.type === 'normal' && Array.isArray(w.tabs) && w.tabs.length <= 1;
    } catch { /* treat as not last */ }
    // The last look: the victim must still be on the URL that was judged.
    try {
      const fresh = await br.tabs.get(victim.id);
      if (!http(fresh?.url) || noFrag(fresh.url) !== (kind === 'popup' ? target : opener)) return keep('moved');
    } catch { return keep('gone'); }
    if (c.closed) return;
    c.closed = true;
    this.cands.delete(c.id);
    try {
      if (last) await br.tabs.update(victim.id, { url: 'about:blank' });
      else await br.tabs.remove(victim.id);
    } catch { return keep('gone'); }
    this.d.bridge.popclosed(id, last ? 'blanked' : 'removed');
    this.d.onClosed?.(survivor.id);
  }
}
