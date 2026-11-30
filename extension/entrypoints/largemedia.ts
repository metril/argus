import { runLargeMedia, LM_MSG } from '../lib/largemedia-page';

// Not in the manifest and not registered: the background injects it into a tab once Argus held
// large media back there (`lib/largemedia.ts`), so a page without the switch never runs it.
export default defineUnlistedScript(() => {
  const g = globalThis as any;
  // Injected again (a restarted background does not know it already ran): the first run keeps working.
  if (g.__argusLm) return;
  g.__argusLm = true;
  const api = g.browser ?? g.chrome;
  runLargeMedia({
    doc: document,
    send: (m) => new Promise((resolve) => {
      try {
        const p = api.runtime.sendMessage(m, (r: unknown) => resolve(r as { ok?: boolean } | undefined));
        // Firefox answers with a promise; Chrome through the callback (and also a promise in MV3).
        (p as Promise<unknown> | undefined)?.then?.((r) => resolve(r as { ok?: boolean } | undefined), () => resolve(undefined));
      } catch { resolve(undefined); }
    }),
    listen: (f) => api.runtime.onMessage.addListener((m: Record<string, unknown>, sender: { id?: string }) => {
      if (m && typeof m === 'object' && LM_MSG in m && sender?.id === api.runtime.id) f(m);
      return undefined;
    }),
  });
});
