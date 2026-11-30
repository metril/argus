import { LM_MSG, LM_SCRIPT_FILE, bare } from './largemedia-page';
import { fromExtensionPage } from './messages';
import { switchHost } from './switches';

/** The proxy's rule text of a held-back request: `no-large-media: <site> true`. */
export const LM_RULE = 'no-large-media:';
/** `x-adblock` of the answer to a held-back request. */
export const LM_TAG = 'large-media';

export interface MediaBridge {
  /** Let the page's large media through (`all`: until revoked). null: not connected, or no answer. */
  allowMedia(page: string, all: boolean): Promise<{ ok: boolean; bound: boolean } | null>;
  revokeMedia(page: string): void;
}

interface Tabs {
  get(id: number): Promise<{ url?: string }>;
  sendMessage(id: number, msg: unknown): Promise<unknown>;
}
interface Scripting { executeScript(o: { target: { tabId: number; allFrames?: boolean }; files: string[] }): Promise<unknown> }
interface Sender { id?: string; url?: string; tab?: { id?: number } }

/** URLs remembered per tab for the content script (the newest). */
export const MAX_URLS = 200;

interface TabState {
  /** The URLs held back on this page (as the proxy logs them: no query). */
  urls: string[];
  /** The script was injected into this page. */
  injected: boolean;
  /** "Load all on this page": the pages (frame URLs) allowed, and the host the tab was on. */
  all?: { host: string; pages: string[] };
}

/**
 * Click-to-load for `no-large-media`, in the background: injects the in-page script once Argus
 * held something back in a tab, relays the user's click (or "Load all on this page") to the proxy,
 * and takes the allowance back when the tab leaves the site. Memory only: a restart forgets it,
 * which only costs the buttons (the proxy keeps its own allowances, which expire by themselves).
 */
export class LargeMedia {
  private tabs = new Map<number, TabState>();
  constructor(private d: {
    tabs: Tabs;
    scripting: Scripting;
    bridge: MediaBridge;
    ownId: string;
    base: string;
    /** The URLs of every frame of a tab (`webNavigation.getAllFrames`). */
    frames(tabId: number): Promise<string[]>;
  }) {}

  private tab(id: number): TabState {
    const t = this.tabs.get(id) ?? { urls: [], injected: false };
    this.tabs.set(id, t);
    return t;
  }

  /** Argus held these URLs back in the tab: inject the script (once per page) and tell it. */
  async onHeld(tabId: number, urls: string[]): Promise<void> {
    if (tabId < 0 || urls.length === 0) return;
    const t = this.tab(tabId);
    const fresh = urls.map(bare).filter((u) => !t.urls.includes(u));
    if (fresh.length === 0 && t.injected) return;
    t.urls = [...t.urls, ...fresh].slice(-MAX_URLS);
    try {
      if (!t.injected) {
        await this.d.scripting.executeScript({ target: { tabId, allFrames: true }, files: [LM_SCRIPT_FILE] });
        t.injected = true;
      }
      await this.d.tabs.sendMessage(tabId, { [LM_MSG]: 'urls', urls: t.urls });
    } catch { /* restricted page or the tab is gone */ }
  }

  /** A document of the tab's top frame committed: what was held back on the old page is gone; "Load all" ends with the site. */
  async onCommitted(tabId: number, url: string): Promise<void> {
    const t = this.tabs.get(tabId);
    if (!t) return;
    t.urls = []; t.injected = false;
    await this.leaveIfAway(tabId, url);
  }

  /** The tab's URL changed (also within a page). */
  async onUrl(tabId: number, url: string): Promise<void> { await this.leaveIfAway(tabId, url); }

  private async leaveIfAway(tabId: number, url: string): Promise<void> {
    const t = this.tabs.get(tabId);
    if (!t?.all || switchHost(url) === t.all.host) return;
    this.revoke(t);
  }

  private revoke(t: TabState): void {
    const a = t.all;
    t.all = undefined;
    for (const p of a?.pages ?? []) this.d.bridge.revokeMedia(p);
  }

  onRemoved(tabId: number): void {
    const t = this.tabs.get(tabId);
    this.tabs.delete(tabId);
    if (t?.all) this.revoke(t);
  }

  /** Is "Load all on this page" in force for the tab? */
  all(tabId: number): boolean { return !!this.tabs.get(tabId)?.all; }

  /** "Load all on this page": every frame of the page may load its large media, until the tab leaves the site. */
  async loadAll(tabId: number): Promise<{ ok: boolean; bound?: boolean }> {
    let top = '';
    try { top = (await this.d.tabs.get(tabId)).url ?? ''; } catch { return { ok: false }; }
    const host = switchHost(top);
    if (!host) return { ok: false };
    const frames = await this.d.frames(tabId).catch(() => [] as string[]);
    const pages = [...new Set([top, ...frames].filter((u) => switchHost(u) !== ''))];
    let bound = true;
    for (const p of pages) {
      const r = await this.d.bridge.allowMedia(p.replace(/#.*$/, ''), true);
      if (!r?.ok) { for (const q of pages) this.d.bridge.revokeMedia(q); return { ok: false }; }
      bound = bound && r.bound;
    }
    const t = this.tab(tabId);
    if (t.all) this.revoke(t);
    t.all = { host, pages };
    try { await this.d.tabs.sendMessage(tabId, { [LM_MSG]: 'reload-all' }); } catch { /* no script in this page yet */ }
    return { ok: true, bound };
  }

  /** The in-page button was pressed in a frame whose document is `page`: one click's window for that page. */
  private async allowOne(tabId: number, page: string): Promise<{ ok: boolean }> {
    if (switchHost(page) === '') return { ok: false };
    const r = await this.d.bridge.allowMedia(page.replace(/#.*$/, ''), false);
    return { ok: !!r?.ok };
  }

  /** Messages of the in-page script and the popup; undefined when the message is not ours. */
  handle(msg: { type?: string; tabId?: number; url?: string } & Record<string, unknown>, sender: Sender | undefined): Promise<unknown> | undefined {
    if (msg?.[LM_MSG] === 'allow') {
      const id = sender?.tab?.id;
      if (sender?.id !== this.d.ownId || typeof id !== 'number' || typeof msg.url !== 'string') return undefined;
      return this.allowOne(id, msg.url);
    }
    if (msg?.type === 'lm-all') {
      if (!fromExtensionPage(sender, this.d.ownId, this.d.base) || typeof msg.tabId !== 'number') return undefined;
      return this.loadAll(msg.tabId);
    }
    return undefined;
  }
}

/** Held-back URLs among a response's headers (the proxy tags its answer `x-adblock: large-media`). */
export const isHeld = (headers: { name: string; value?: string }[] | undefined): boolean =>
  !!headers?.some((h) => h.name.toLowerCase() === 'x-adblock' && (h.value ?? '').toLowerCase() === LM_TAG);

/** How many files Argus held back on the page: the log rows of the switch after `floor` (the log position when the page started), one per URL without its query (a browser may ask for the same file more than once). */
export const heldCount = (rows: { seq: number; url: string; rule: string | null }[], floor: number): number =>
  new Set(rows.filter((r) => r.seq > floor && r.rule?.startsWith(LM_RULE)).map(r => bare(r.url))).size;
