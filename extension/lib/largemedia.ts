import { LM_MSG, LM_SCRIPT_FILE, bare } from './largemedia-page';
import { fromExtensionPage } from './messages';
import { switchHost } from './switches';

/** The proxy's rule text of a held-back request: `no-large-media: <site> true`. */
export const LM_RULE = 'no-large-media:';

export interface MediaBridge {
  /** Let the page's large media through (`all`: until revoked). null: not connected, or no answer. */
  allowMedia(page: string, all: boolean): Promise<{ ok: boolean; bound: boolean } | null>;
  revokeMedia(page: string): void;
}

interface Tabs {
  get(id: number): Promise<{ url?: string }>;
  sendMessage(id: number, msg: unknown, opts?: { frameId: number }): Promise<unknown>;
}
interface Scripting { executeScript(o: { target: { tabId: number; allFrames?: boolean; frameIds?: number[] }; files: string[] }): Promise<unknown> }
interface Sender { id?: string; url?: string; tab?: { id?: number } }

/** URLs remembered per tab for the content script (the newest). */
export const MAX_URLS = 200;

/** Frame key of a held-back request whose frame is not known: the script goes into every frame. */
const ANY = -1;

interface FrameState {
  /** The URLs held back in this frame (as the proxy logs them: no query). */
  urls: string[];
  /** The script was injected into this frame. */
  injected: boolean;
}

interface TabState {
  /** The frames something was held back in, by frame id. */
  frames: Map<number, FrameState>;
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
    const t = this.tabs.get(id) ?? { frames: new Map() };
    this.tabs.set(id, t);
    return t;
  }

  /**
   * The proxy held these URLs back in a frame of the tab (said by its log, which a page cannot
   * forge): inject the script into that frame (once per document) and tell it. `frameId` unknown:
   * every frame of the tab.
   */
  async onHeld(tabId: number, urls: string[], frameId?: number): Promise<void> {
    if (tabId < 0 || urls.length === 0) return;
    const key = typeof frameId === 'number' && frameId >= 0 ? frameId : ANY;
    const t = this.tab(tabId);
    const f = t.frames.get(key) ?? { urls: [], injected: false };
    t.frames.set(key, f);
    const fresh = urls.map(bare).filter((u) => !f.urls.includes(u));
    if (fresh.length === 0 && f.injected) return;
    f.urls = [...f.urls, ...fresh].slice(-MAX_URLS);
    try {
      if (!f.injected) {
        const target = key === ANY ? { tabId, allFrames: true } : { tabId, frameIds: [key] };
        await this.d.scripting.executeScript({ target, files: [LM_SCRIPT_FILE] });
        f.injected = true;
      }
      const msg = { [LM_MSG]: 'urls', urls: f.urls };
      if (key === ANY) await this.d.tabs.sendMessage(tabId, msg);
      else await this.d.tabs.sendMessage(tabId, msg, { frameId: key });
    } catch { /* restricted page or the tab is gone */ }
  }

  /** Rows of the proxy's log (`/ext/log`): the ones it held back for `no-large-media` start the script in their frame. */
  async onRows(rows: { tabId: number; frameId?: number; url: string; rule: string | null }[]): Promise<void> {
    await Promise.all(rows.filter((r) => r.tabId >= 0 && r.rule?.startsWith(LM_RULE)).map((r) => this.onHeld(r.tabId, [r.url], r.frameId)));
  }

  /** A frame below the top one loaded a new document: the script is gone from it. */
  onFrameCommitted(tabId: number, frameId: number): void {
    this.tabs.get(tabId)?.frames.delete(frameId);
  }

  /** A document of the tab's top frame committed: what was held back on the old page is gone; "Load all" ends with the site. */
  async onCommitted(tabId: number, url: string): Promise<void> {
    const t = this.tabs.get(tabId);
    if (!t) return;
    t.frames.clear();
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

  /** The in-page button was pressed in a frame whose document is `page` (the sender's own URL, never what the message says). */
  private async allowOne(page: string): Promise<{ ok: boolean }> {
    if (switchHost(page) === '') return { ok: false };
    const r = await this.d.bridge.allowMedia(page.replace(/#.*$/, ''), false);
    return { ok: !!r?.ok };
  }

  /** Messages of the in-page script and the popup; undefined when the message is not ours. */
  handle(msg: { type?: string; tabId?: number } & Record<string, unknown>, sender: Sender | undefined): Promise<unknown> | undefined {
    if (msg?.[LM_MSG] === 'allow') {
      const id = sender?.tab?.id;
      if (sender?.id !== this.d.ownId || typeof id !== 'number' || typeof sender.url !== 'string') return undefined;
      return this.allowOne(sender.url);
    }
    if (msg?.type === 'lm-all') {
      if (!fromExtensionPage(sender, this.d.ownId, this.d.base) || typeof msg.tabId !== 'number') return undefined;
      return this.loadAll(msg.tabId);
    }
    return undefined;
  }
}

/** How many files Argus held back on the page: the log rows of the switch after `floor` (the log position when the page started), one per URL without its query (a browser may ask for the same file more than once). */
export const heldCount = (rows: { seq: number; url: string; rule: string | null }[], floor: number): number =>
  new Set(rows.filter((r) => r.seq > floor && r.rule?.startsWith(LM_RULE)).map(r => bare(r.url))).size;
