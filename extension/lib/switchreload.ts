import { fromExtensionPage } from './messages';
import { switchHost } from './switches';

/** The popup holds this port open while it is showing: when it closes, the pages whose switches changed are reloaded. */
export const SWITCH_PORT = 'popup-switches';

interface Tabs {
  get(id: number): Promise<{ id?: number; url?: string }>;
  reload(id: number, p?: { bypassCache?: boolean }): Promise<void>;
}
interface Sender { id?: string; url?: string }
interface PortLike { name: string; sender?: Sender; onDisconnect: { addListener(f: () => void): void }; disconnect(): void }

/**
 * Pages whose per-site switches changed, reloaded with `bypassCache` when the popup closes (as
 * uBlock Origin does) or at once on "Reload now". A bypass reload skips the HTTP cache and the
 * service worker, so the first load already sees the new switches. A tab that closed, or that
 * went to another site meanwhile, is left alone; each tab is reloaded once.
 */
export class SwitchReload {
  private pending = new Map<number, string>();
  constructor(private tabs: Tabs, private ownId: string, private base: string) {}

  private ours(sender: Sender | undefined) { return fromExtensionPage(sender, this.ownId, this.base); }

  /** `switch-changed` / `switch-reload` messages; undefined when the message is not ours or the sender is not an extension page. */
  handle(msg: { type?: string; tabId?: number; host?: string } | undefined, sender: Sender | undefined): Promise<unknown> | undefined {
    if (msg?.type !== 'switch-changed' && msg?.type !== 'switch-reload') return undefined;
    if (!this.ours(sender) || typeof msg.tabId !== 'number') return undefined;
    const id = msg.tabId;
    if (msg.type === 'switch-changed') {
      this.pending.set(id, typeof msg.host === 'string' ? msg.host : '');
      return Promise.resolve({ ok: true });
    }
    return this.reload(id).then(() => ({ ok: true }));
  }

  /** The popup's port: anything else is not ours to touch. */
  onConnect(port: PortLike): boolean {
    if (port.name !== SWITCH_PORT) return false;
    if (!this.ours(port.sender)) { try { port.disconnect(); } catch { /* ignore */ } return true; }
    port.onDisconnect.addListener(() => void this.flush());
    return true;
  }

  has(tabId: number) { return this.pending.has(tabId); }

  private async reload(id: number): Promise<void> {
    const host = this.pending.get(id);
    if (host === undefined) return;
    this.pending.delete(id);
    try {
      const t = await this.tabs.get(id);
      if (host && switchHost(t.url) !== host) return;
      await this.tabs.reload(id, { bypassCache: true });
    } catch { /* the tab is gone */ }
  }

  private async flush(): Promise<void> {
    await Promise.all([...this.pending.keys()].map((id) => this.reload(id)));
  }
}
