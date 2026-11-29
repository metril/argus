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

/** Runs inside every http(s) frame: passive, capture-phase, no DOM writes. */
export function runGuard(g: any = globalThis, send?: (m: object) => void): void {
  // Firefox's content-script global is a sandbox, not the window: `top` and the listeners belong to the window.
  const win = g.window ?? g;
  // Injected into open tabs and also registered: whichever runs second does nothing.
  if (g.__argusGuard) return;
  g.__argusGuard = true;
  const api = g.browser ?? g.chrome;
  const out = send ?? ((m: object) => { try { const p = api?.runtime?.sendMessage?.(m); p?.catch?.(() => {}); } catch { /* context gone */ } });
  let top = false;
  try { top = win.top === win; } catch { /* cross-origin top */ }
  if (top) out({ [GUARD_MSG]: 'hello' });
  const on = (ev: any) => {
    if (!ev || ev.isTrusted !== true) return;
    try {
      const path: any[] = typeof ev.composedPath === 'function' ? ev.composedPath() : [ev.target];
      const a = path.find((n) => n && n.localName === 'a' && typeof n.href === 'string' && n.href !== '');
      if (a) out({ [GUARD_MSG]: 'click', href: a.href });
    } catch { /* ignore */ }
  };
  for (const t of ['mousedown', 'auxclick', 'click']) win.addEventListener?.(t, on, { capture: true, passive: true });
}

/** Ignores the scheme and the fragment, like uBO's `areDifferentURLs`. */
export function urlKey(u: string): string {
  try { const x = new URL(u); return `${x.host.toLowerCase()}${x.pathname}${x.search}`; } catch { return u; }
}

/** The background's memory of what the guard script reported, per tab. */
export class ClickGuard {
  private tabs = new Map<number, { present: boolean; clicks: { key: string; at: number }[] }>();
  constructor(private now: () => number = Date.now) {}

  /** A report from the guard script (`frameId` 0 is the top frame). */
  onMessage(tabId: number, frameId: number, m: { [k: string]: unknown }): void {
    if (tabId < 0) return;
    const e = this.tabs.get(tabId) ?? { present: false, clicks: [] };
    this.tabs.set(tabId, e);
    if (m[GUARD_MSG] === 'hello' && frameId === 0) e.present = true;
    else if (m[GUARD_MSG] === 'click' && typeof m.href === 'string' && m.href.length <= 8192) {
      const at = this.now();
      e.clicks = [...e.clicks.filter((c) => at - c.at <= KEEP_MS), { key: urlKey(m.href), at }].slice(-KEEP_N);
    }
  }
  /** The tab's top frame committed a new document: its script says hello again. */
  onNavigated(tabId: number): void { const e = this.tabs.get(tabId); if (e) e.present = false; }
  forget(tabId: number): void { this.tabs.delete(tabId); }
  /** Whether the guard script is known to run in this tab's current page. */
  has(tabId: number): boolean { return this.tabs.get(tabId)?.present === true; }
  /** A link to `url` was pressed in the tab no earlier than `CLICK_WINDOW_MS` before `since`. */
  clicked(tabId: number, url: string, since: number): boolean {
    const k = urlKey(url);
    return !!this.tabs.get(tabId)?.clicks.some((c) => c.key === k && c.at >= since - CLICK_WINDOW_MS && this.now() - c.at <= KEEP_MS);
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
