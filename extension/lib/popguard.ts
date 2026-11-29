/**
 * Click guard for pop-up closes (uBO's "maybe good popup"): a tiny content script reports the
 * href of a link the user just pressed, so a tab opened by that link is never closed as a pop-up.
 * Registered at runtime through the `scripting` permission while connected (like the friendly
 * frames script), so the manifest, and the install prompt, stay as they are.
 */

export const GUARD_SCRIPT_ID = 'argus-popup-guard';
/** Where WXT emits `entrypoints/popup-guard.content.ts`. */
export const GUARD_SCRIPT_FILE = 'content-scripts/popup-guard.js';
export const GUARD_MSG = 'argusGuard';
/** How long a click can precede the tab it opened. */
export const CLICK_WINDOW_MS = 5000;
const KEEP_MS = 15_000;
const KEEP_N = 8;
/** A submit counts only this soon after a trusted pointer or key event. */
const GESTURE_MS = 1000;
/** Key of a click whose link could not be seen: it matches every URL. */
const ANY = '*';
const pathKey = (u: string): string => { try { const x = new URL(u); return `${x.host.toLowerCase()}${x.pathname}`; } catch { return u; } };

/** Runs inside every http(s) frame: passive, capture-phase, no DOM writes. */
export function runGuard(g: any = globalThis, send?: (m: object) => void): void {
  // Firefox's content-script global is a sandbox, not the window: `top` and the listeners belong to the window.
  const win = g.window ?? g;
  // Injected into open tabs and also registered: whichever runs second adds no listeners but says
  // hello again, so a restarted background (which forgot every tab) learns that this page is guarded.
  const already = g.__argusGuard === true;
  g.__argusGuard = true;
  const api = g.browser ?? g.chrome;
  const out = send ?? ((m: object) => { try { const p = api?.runtime?.sendMessage?.(m); p?.catch?.(() => {}); } catch { /* context gone */ } });
  let top = false;
  try { top = win.top === win; } catch { /* cross-origin top */ }
  if (top) out({ [GUARD_MSG]: 'hello' });
  // The listeners of the first run send through the latest run's channel (the first one dies with its extension context).
  g.__argusOut = out;
  if (already) return;
  const emit = (m: object) => (g.__argusOut ?? out)(m);
  const isLink = (n: any) => n && (n.localName === 'a' || n.localName === 'area') && typeof n.href === 'string' && n.href !== '';
  const pathOf = (ev: any): any[] => (typeof ev.composedPath === 'function' ? ev.composedPath() : [ev.target]);
  const nowMs = (): number => { try { return (win.performance ?? g.performance ?? performance).now(); } catch { return Date.now(); } };
  // The shadow root of an element, closed or not, where the browser lets a content script see it:
  // `element.openOrClosedShadowRoot` (Firefox) or `dom.openOrClosedShadowRoot(element)` (Chrome).
  const domApi = api?.dom?.openOrClosedShadowRoot;
  const rootOf = (n: any): any => { try { return n?.openOrClosedShadowRoot ?? (typeof domApi === 'function' ? domApi.call(api.dom, n) : undefined) ?? n?.shadowRoot ?? null; } catch { return null; } };
  const canSeeClosed = (n: any): boolean => typeof domApi === 'function' || (n != null && 'openOrClosedShadowRoot' in n);
  // Only a real gesture (a trusted pointer or key event, seen by this frame) vouches for a submit.
  let gesture: { at: number; kind: 'pointer' | 'key' } | undefined;
  const note = (kind: 'pointer' | 'key') => (ev: any) => { if (ev && ev.isTrusted === true) gesture = { at: nowMs(), kind }; };
  /** The link the pointer is over inside the (possibly closed) shadow roots under `host`, if the browser lets us look. */
  const linkInRoots = (host: any, ev: any): any => {
    let el = host;
    for (let i = 0; i < 8; i++) {
      const root = rootOf(el);
      if (!root || typeof root.elementFromPoint !== 'function' || typeof ev.clientX !== 'number') return undefined;
      const inner = root.elementFromPoint(ev.clientX, ev.clientY);
      if (!inner || inner === el) return undefined;
      const l = typeof inner.closest === 'function' ? inner.closest('a[href],area[href]') : null;
      if (isLink(l)) return l;
      el = inner;
    }
    return undefined;
  };
  /** Whether the first node of the path may hide a link (a shadow host whose content the page keeps closed). */
  const maybeHidden = (n: any): boolean => {
    if (!n) return false;
    if (rootOf(n)) return true;
    // No way to look into roots at all: a custom element is the only shape that can hide one.
    return !canSeeClosed(n) && typeof n.localName === 'string' && n.localName.includes('-');
  };
  const on = (ev: any) => {
    if (!ev || ev.isTrusted !== true) return;
    try {
      const path = pathOf(ev);
      const a = path.find(isLink);
      if (a) emit({ [GUARD_MSG]: 'click', href: a.href });
      else if (maybeHidden(path[0])) {
        // The pointer is over a link inside a shadow root: its real href when the browser shows it,
        // otherwise any link may have been pressed and the opener is kept (only from a pointer event).
        const l = linkInRoots(path[0], ev);
        emit(l ? { [GUARD_MSG]: 'click', href: l.href } : { [GUARD_MSG]: 'click', unknown: true });
      }
    } catch { /* ignore */ }
  };
  // A form submit the user asked for (button or Enter) is a navigation to the form's action; its
  // destination ignores the query a GET form adds, hence `loose`. `requestSubmit()` and a scripted
  // `click()` on a submit button also fire a trusted `submit` event, so a gesture is required:
  // `userActivation.isActive` where it exists, and always a trusted pointer or key event within 1 s.
  const onSubmit = (ev: any) => {
    if (!ev || ev.isTrusted !== true) return;
    try {
      const ua = win.navigator?.userActivation;
      if (ua && ua.isActive !== true) return;
      const age = gesture ? nowMs() - gesture.at : Infinity;
      if (!gesture || age > GESTURE_MS || age < 0) return;
      const path = pathOf(ev);
      const f = path.find((n) => n && n.localName === 'form');
      const sub = ev.submitter;
      const href = f ? (typeof sub?.formAction === 'string' && sub.formAction !== '' ? sub.formAction : f.action) : undefined;
      // `form.action` is the element when a field is named "action": then the destination is unknown
      // and the gesture itself is the evidence, dated from when it happened.
      if (typeof href === 'string' && href !== '') emit({ [GUARD_MSG]: 'click', href, loose: true });
      else emit({ [GUARD_MSG]: 'click', unknown: true, ago: Math.max(0, Math.round(age)) });
    } catch { /* ignore */ }
  };
  const pointer = note('pointer');
  for (const t of ['mousedown', 'auxclick', 'click']) win.addEventListener?.(t, (ev: any) => { pointer(ev); on(ev); }, { capture: true, passive: true });
  win.addEventListener?.('pointerdown', pointer, { capture: true, passive: true });
  win.addEventListener?.('keydown', note('key'), { capture: true, passive: true });
  win.addEventListener?.('submit', onSubmit, { capture: true, passive: true });
}

/** Ignores the scheme and the fragment, like uBO's `areDifferentURLs`. */
export function urlKey(u: string): string {
  try { const x = new URL(u); return `${x.host.toLowerCase()}${x.pathname}${x.search}`; } catch { return u; }
}

/** Which document a hello or a commit is about: `documentId` where the browser has one, else the URL without its fragment. */
export interface DocRef { id?: string; url?: string }
const docKey = (d?: DocRef): string | undefined => d?.id ?? (d?.url ? `u:${d.url.replace(/#.*$/, '')}` : undefined);

interface GuardTab { present: boolean; helloKey?: string; clicks: { key: string; at: number; loose?: boolean }[] }

/** The background's memory of what the guard script reported, per tab. Monotonic time. */
export class ClickGuard {
  private tabs = new Map<number, GuardTab>();
  /** Bumped by every `reset`: a candidate that saw the guard in an earlier epoch needs a fresh hello. */
  epoch = 0;
  constructor(private now: () => number = () => performance.now()) {}

  private tab(tabId: number): GuardTab {
    const e = this.tabs.get(tabId) ?? { present: false, clicks: [] };
    this.tabs.set(tabId, e);
    return e;
  }

  /** A report from the guard script (`frameId` 0 is the top frame; `doc` the sender's document). */
  onMessage(tabId: number, frameId: number, m: { [k: string]: unknown }, doc?: DocRef): void {
    if (tabId < 0) return;
    const e = this.tab(tabId);
    // Present whether the hello comes before or after the commit of its own page (the commit
    // of another document then switches it off again); a re-sent hello after a restart needs no commit.
    if (m[GUARD_MSG] === 'hello' && frameId === 0) { e.present = true; e.helloKey = docKey(doc); }
    else if (m[GUARD_MSG] === 'click') {
      const at = this.now();
      let c: { key: string; at: number; loose?: boolean } | undefined;
      if (m.unknown === true) c = { key: ANY, at: typeof m.ago === 'number' && m.ago >= 0 && m.ago <= GESTURE_MS ? at - m.ago : at };
      else if (typeof m.href === 'string' && m.href.length <= 8192) c = m.loose === true ? { key: pathKey(m.href), at, loose: true } : { key: urlKey(m.href), at };
      if (c) e.clicks = [...e.clicks.filter((x) => at - x.at <= KEEP_MS), c].slice(-KEEP_N);
    }
  }
  /**
   * The tab's top frame committed a document. The guard stays only when it was this very document
   * that said hello (before the commit arrived); otherwise the new page's hello is awaited.
   */
  onNavigated(tabId: number, doc?: DocRef): void {
    const e = this.tab(tabId);
    const k = docKey(doc);
    e.present = k !== undefined && e.helloKey === k;
  }
  forget(tabId: number): void { this.tabs.delete(tabId); }
  /**
   * The bridge disconnected: the guard script is not running any more, so no tab is known to have it
   * until it says hello again. Recorded clicks stay (a click is still a click), so a reconnect can
   * never turn a clicked navigation into a close.
   */
  reset(): void {
    this.epoch++;
    for (const e of this.tabs.values()) { e.present = false; e.helloKey = undefined; }
  }
  /** Whether the guard script is known to run in this tab's current page. */
  has(tabId: number): boolean { return this.tabs.get(tabId)?.present === true; }
  /** A link to `url` was pressed in the tab no earlier than `CLICK_WINDOW_MS` before `since`. */
  clicked(tabId: number, url: string, since: number): boolean {
    const k = urlKey(url);
    const pk = pathKey(url);
    return !!this.tabs.get(tabId)?.clicks.some((c) => (c.key === ANY || c.key === (c.loose ? pk : k)) && c.at >= since - CLICK_WINDOW_MS && this.now() - c.at <= KEEP_MS);
  }
}

/** Registers the content script while the bridge is connected, removes it otherwise. */
export class GuardScript {
  private registered: boolean | null = null;
  private chain: Promise<void> = Promise.resolve();
  constructor(private browser: any) {}

  sync(connected: boolean): Promise<void> {
    this.chain = this.chain.then(async () => { await this.apply(connected); if (connected) await this.injectOpen(); }).catch(() => { /* retried on the next change */ });
    return this.chain;
  }

  private async apply(connected: boolean): Promise<void> {
    const s = this.browser?.scripting;
    if (!s?.registerContentScripts || !s.unregisterContentScripts) return;
    if (this.registered === connected) return;
    const existing: { id: string }[] = (await s.getRegisteredContentScripts?.({ ids: [GUARD_SCRIPT_ID] })) ?? [];
    const has = existing.some((x) => x.id === GUARD_SCRIPT_ID);
    if (connected && !has) {
      await s.registerContentScripts([{
        id: GUARD_SCRIPT_ID,
        js: [GUARD_SCRIPT_FILE],
        matches: ['http://*/*', 'https://*/*'],
        allFrames: true,
        runAt: 'document_start',
        persistAcrossSessions: true,
      }]);
    } else if (!connected && has) {
      await s.unregisterContentScripts({ ids: [GUARD_SCRIPT_ID] });
    }
    this.registered = connected;
  }

  /** Already-open http(s) tabs get the guard now, without a reload (idempotent: see `runGuard`). */
  async injectOpen(): Promise<void> {
    const b = this.browser;
    if (!b?.scripting?.executeScript || !b.tabs?.query) return;
    let tabs: { id?: number }[] = [];
    try { tabs = await b.tabs.query({ url: ['http://*/*', 'https://*/*'] }); } catch { return; }
    await Promise.all(tabs.map(async (t) => {
      if (typeof t.id !== 'number') return;
      try { await b.scripting.executeScript({ target: { tabId: t.id, allFrames: true }, files: [GUARD_SCRIPT_FILE] }); } catch { /* restricted or discarded tab */ }
    }));
  }
}
