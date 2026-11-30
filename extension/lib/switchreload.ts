import { fromExtensionPage } from './messages';
import { switchHost } from './switches';

/** Every popup holds a port named `popup-switches:<its id>` open while it shows: when it closes, the pages that popup changed are reloaded. */
export const SWITCH_PORT = 'popup-switches';
const portId = (name: string) => (name.startsWith(`${SWITCH_PORT}:`) && name.length > SWITCH_PORT.length + 1 ? name.slice(SWITCH_PORT.length + 1) : undefined);

/** Pages to reload per popup: popup id to (tab id to the host the change was for). */
export type Pending = Record<string, Record<string, string>>;
/** Where `pending` survives a background restart (`storage.session`). */
export interface PendingStore { get(): Promise<Pending | undefined>; set(p: Pending): Promise<void> }

const KEY = 'switchReloadPending';
/** `storage.session` (Chrome MV3, Firefox 115+); undefined where the browser has none (then the set lives in memory only). */
export function sessionPendingStore(area: { get(k: string): Promise<Record<string, unknown>>; set(v: Record<string, unknown>): Promise<void> } | undefined): PendingStore | undefined {
  if (!area) return undefined;
  return {
    get: async () => ((await area.get(KEY))?.[KEY] as Pending | undefined),
    set: (p) => area.set({ [KEY]: p }),
  };
}

interface Tabs {
  get(id: number): Promise<{ id?: number; url?: string }>;
  reload(id: number, p?: { bypassCache?: boolean }): Promise<void>;
}
interface Sender { id?: string; url?: string }
interface PortLike { name: string; sender?: Sender; onDisconnect: { addListener(f: () => void): void }; disconnect(): void }
type Msg = { type?: string; tabId?: number; host?: string; popup?: string } | undefined;

/**
 * Pages whose per-site switches changed, reloaded with `bypassCache` when the popup that changed
 * them closes (as uBlock Origin does) or at once on "Reload now". A bypass reload skips the HTTP
 * cache and the service worker, so the first load already sees the new switches. A tab that closed,
 * or that went to another site meanwhile, is left alone; each tab is reloaded once. Each popup
 * has its own set (closing one never reloads another's tabs). The sets are kept in `store`, so a
 * background restart while a popup is open loses nothing; `restore` flushes what no popup is
 * left to flush.
 */
export class SwitchReload {
  private pending: Pending = {};
  private live = new Map<string, number>();
  private ready: Promise<void> | undefined;
  constructor(private tabs: Tabs, private ownId: string, private base: string, private store?: PendingStore) {}

  private ours(sender: Sender | undefined) { return fromExtensionPage(sender, this.ownId, this.base); }

  private load(): Promise<void> {
    return (this.ready ??= (async () => {
      let saved: Pending | undefined;
      try { saved = await this.store?.get(); } catch { /* none */ }
      for (const [popup, tabs] of Object.entries(saved ?? {})) this.pending[popup] = { ...tabs, ...this.pending[popup] };
    })());
  }
  private async save() { try { await this.store?.set(this.pending); } catch { /* memory only */ } }

  /** `switch-changed` / `switch-reload` messages; undefined when the message is not ours or the sender is not an extension page. */
  handle(msg: Msg, sender: Sender | undefined): Promise<unknown> | undefined {
    if (msg?.type !== 'switch-changed' && msg?.type !== 'switch-reload') return undefined;
    if (!this.ours(sender) || typeof msg.tabId !== 'number' || typeof msg.popup !== 'string' || !msg.popup) return undefined;
    const { tabId: id, popup } = msg;
    if (msg.type === 'switch-changed') {
      const host = typeof msg.host === 'string' ? msg.host : '';
      return this.load().then(() => { (this.pending[popup] ??= {})[id] = host; return this.save(); }).then(() => ({ ok: true }));
    }
    return this.load().then(() => this.reload(id)).then(() => ({ ok: true }));
  }

  /** A popup's port: anything else is not ours to touch. */
  onConnect(port: PortLike): boolean {
    const popup = portId(port.name);
    if (popup === undefined) return false;
    if (!this.ours(port.sender)) { try { port.disconnect(); } catch { /* ignore */ } return true; }
    this.live.set(popup, (this.live.get(popup) ?? 0) + 1);
    port.onDisconnect.addListener(() => {
      const n = (this.live.get(popup) ?? 1) - 1;
      if (n > 0) { this.live.set(popup, n); return; }
      this.live.delete(popup);
      void this.flush(popup);
    });
    return true;
  }

  has(tabId: number) { return Object.values(this.pending).some((t) => String(tabId) in t); }

  /**
   * After a background restart: what an earlier worker kept for popups that have not come back
   * (their port reconnects within `graceMs` when the popup is still open) is reloaded now.
   */
  async restore(graceMs: number): Promise<void> {
    await this.load();
    for (const popup of Object.keys(this.pending)) {
      setTimeout(() => { if (!this.live.has(popup)) void this.flush(popup); }, graceMs);
    }
  }

  private async reload(id: number): Promise<void> {
    let host: string | undefined;
    for (const [popup, tabs] of Object.entries(this.pending)) {
      const h = tabs[id];
      if (h === undefined) continue;
      host ??= h;
      delete tabs[id];
      if (!Object.keys(tabs).length) delete this.pending[popup];
    }
    if (host === undefined) return;
    await this.save();
    try {
      const t = await this.tabs.get(id);
      if (host && switchHost(t.url) !== host) return;
      await this.tabs.reload(id, { bypassCache: true });
    } catch { /* the tab is gone */ }
  }

  private async flush(popup: string): Promise<void> {
    await this.load();
    await Promise.all(Object.keys(this.pending[popup] ?? {}).map((id) => this.reload(Number(id))));
  }
}

interface Runtime { connect(p: { name: string }): { disconnect(): void; onDisconnect: { addListener(f: () => void): void } } }
/**
 * The popup's side: keeps the port open, and opens it again when the background goes away under
 * it (a service worker restart) so the background still knows this popup is showing.
 */
export function holdSwitchPort(runtime: Runtime, popupId: string, retryMs = 200): () => void {
  let port: { disconnect(): void } | undefined;
  let closed = false;
  const open = () => {
    if (closed) return;
    try {
      const p = runtime.connect({ name: `${SWITCH_PORT}:${popupId}` });
      port = p;
      p.onDisconnect.addListener(() => { if (port === p) { port = undefined; if (!closed) setTimeout(open, retryMs); } });
    } catch { /* no background */ }
  };
  open();
  return () => { closed = true; try { port?.disconnect(); } catch { /* gone */ } };
}
