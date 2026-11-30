/**
 * Click-to-load for large media that `no-large-media` held back (uBO's load-large-media-interactive).
 * Injected into a tab by the background once Argus held something back there, so a site without
 * the switch (or with nothing large) never gets it. The background says which URLs were held
 * back; this script finds the failed `<img>`, `<video>` and `<audio>` that asked for them, puts a
 * "Click to load" button over each one, and on a click asks the background to let the page's large
 * media through for a moment, then loads that one element again.
 */

/** Message key of every message between this script and the background. */
export const LM_MSG = 'argusLm';
/** Where WXT emits `entrypoints/largemedia.ts` (an unlisted script, like the picker). */
export const LM_SCRIPT_FILE = '/largemedia.js';

/** The URL as the proxy logs it: no query, no fragment. */
export const bare = (u: string): string => u.split(/[?#]/)[0]!;

const MEDIA = new Set(['video', 'audio']);

export interface LmEnv {
  doc: Document;
  /** Send to the background; resolves with its answer (or undefined when it is gone). */
  send(msg: Record<string, unknown>): Promise<{ ok?: boolean } | undefined>;
  /** Called with the listener the background's messages are delivered to. */
  listen(f: (msg: Record<string, unknown>) => void): void;
  /** Whether a click is the user's (default: the browser's `isTrusted`). */
  trusted?(ev: Event): boolean;
}

/** The URLs an element asked for: what it loaded or tried to load, and its `<source>` children. */
function urlsOf(el: Element): string[] {
  const out: string[] = [];
  const add = (u: unknown) => { if (typeof u === 'string' && u) out.push(bare(new URL(u, el.ownerDocument.baseURI).href)); };
  const tag = el.localName;
  if (tag === 'img') { add((el as HTMLImageElement).currentSrc); add((el as HTMLImageElement).src); }
  else if (MEDIA.has(tag)) {
    const m = el as HTMLMediaElement;
    add(m.currentSrc); add(m.src);
    for (const s of Array.from(m.querySelectorAll('source'))) add(s.src);
  }
  return out;
}

/** Did the element fail to load? An image with no pixels, a media element with an error or no usable source. */
function failed(el: Element): boolean {
  if (el.localName === 'img') { const i = el as HTMLImageElement; return i.complete && i.naturalWidth === 0; }
  const m = el as HTMLMediaElement;
  return !!m.error || m.networkState === 3;
}

/** Load the element again (its request goes to the proxy, which now lets it through). */
function reload(el: Element): void {
  if (el.localName === 'img') {
    const i = el as HTMLImageElement;
    // Setting the attribute again restarts the load, even to the same value.
    const srcset = i.getAttribute('srcset');
    const src = i.getAttribute('src');
    if (srcset !== null) { i.removeAttribute('srcset'); i.setAttribute('srcset', srcset); }
    if (src !== null) { i.removeAttribute('src'); i.setAttribute('src', src); }
  } else {
    (el as HTMLMediaElement).load();
  }
}

export interface LmPage {
  stop(): void;
  marked(): number;
  /** The closed shadow root the buttons live in (for tests: nothing of the page can reach it). */
  root(): ShadowRoot | undefined;
}

export function runLargeMedia(env: LmEnv, win: Window & typeof globalThis = globalThis as never): LmPage {
  const { doc } = env;
  const held = new Set<string>();
  const overlays = new Map<Element, HTMLElement>();
  let host: HTMLElement | undefined;
  let root: ShadowRoot | undefined;
  let timer: ReturnType<typeof setInterval> | undefined;
  let stopped = false;

  // The buttons live in a closed shadow root: the page's CSS and scripts can reach neither them
  // nor their styles. The host element itself is styled inline with `!important` (which beats any
  // `!important` of a stylesheet) and has no id or class to select. Only a click the user made
  // counts, so a script of the page cannot press the buttons.
  const BTN = 'all:initial;position:absolute;display:flex;align-items:center;justify-content:center;box-sizing:border-box;min-width:72px;min-height:28px;border:1px dashed #888;background:rgba(32,32,32,.82);color:#fff;font:600 13px system-ui,sans-serif;cursor:pointer;z-index:2147483647;';
  const HOST_STYLE: [string, string][] = [
    ['all', 'initial'], ['position', 'absolute'], ['top', '0'], ['left', '0'], ['width', '0'], ['height', '0'],
    ['display', 'block'], ['visibility', 'visible'], ['opacity', '1'], ['overflow', 'visible'], ['pointer-events', 'auto'],
  ];
  const ensureRoot = (): ShadowRoot => {
    if (host?.isConnected && root) return root;
    host = doc.createElement('div');
    for (const [k, v] of HOST_STYLE) host.style.setProperty(k, v, 'important');
    root = host.attachShadow({ mode: 'closed' });
    (doc.documentElement ?? doc.body).append(host);
    return root;
  };

  const place = (el: Element, ov: HTMLElement) => {
    const r = el.getBoundingClientRect();
    const sx = win.scrollX || 0;
    const sy = win.scrollY || 0;
    const s = ov.style;
    s.left = `${Math.round(r.left + sx)}px`;
    s.top = `${Math.round(r.top + sy)}px`;
    s.width = `${Math.max(72, Math.round(r.width))}px`;
    s.height = `${Math.max(28, Math.round(r.height))}px`;
  };

  const drop = (el: Element) => { overlays.get(el)?.remove(); overlays.delete(el); };

  const mark = (el: Element) => {
    if (stopped || overlays.has(el)) return;
    const ov = doc.createElement('button');
    ov.type = 'button';
    ov.style.cssText = BTN;
    ov.setAttribute('data-argus-lm', '');
    ov.textContent = 'Click to load';
    ov.title = 'Argus held this back because it is large. Click to load it.';
    ov.addEventListener('click', (ev) => {
      ev.preventDefault(); ev.stopPropagation();
      if (!(env.trusted ?? ((e: Event) => e.isTrusted === true))(ev)) return;
      ov.disabled = true;
      void env.send({ [LM_MSG]: 'allow' }).then((r) => {
        if (r?.ok) { drop(el); reload(el); } else { ov.disabled = false; ov.textContent = "Can't load"; }
      });
    });
    ensureRoot().append(ov);
    overlays.set(el, ov);
    place(el, ov);
    if (!timer) timer = setInterval(tidy, 500);
  };

  /** Keep each button over its element; forget an element that loaded or left the page. */
  function tidy() {
    for (const [el, ov] of overlays) {
      if (!el.isConnected || !failed(el) || !urlsOf(el).some((u) => held.has(u))) { drop(el); continue; }
      place(el, ov);
    }
    if (overlays.size === 0 && timer) { clearInterval(timer); timer = undefined; }
  }

  const scan = () => {
    if (held.size === 0) return;
    for (const el of Array.from(doc.querySelectorAll('img,video,audio'))) {
      if (!overlays.has(el) && failed(el) && urlsOf(el).some((u) => held.has(u))) mark(el);
    }
  };

  // An element that fails after this script started (error events do not bubble: capture them).
  const onError = (ev: Event) => {
    const t = ev.target as Element | null;
    const el = t?.localName === 'source' ? t.parentElement : t;
    if (el && ['img', 'video', 'audio'].includes(el.localName)) setTimeout(scan, 0);
  };
  doc.addEventListener('error', onError, true);

  env.listen((m) => {
    if (m[LM_MSG] === 'urls' && Array.isArray(m.urls)) {
      for (const u of m.urls) if (typeof u === 'string') held.add(bare(u));
      scan();
    } else if (m[LM_MSG] === 'reload-all') {
      // "Load all on this page": every held-back element of this frame loads again.
      for (const el of Array.from(doc.querySelectorAll('img,video,audio'))) {
        if (failed(el) && urlsOf(el).some((u) => held.has(u))) { drop(el); reload(el); }
      }
    }
  });

  return {
    stop() { stopped = true; if (timer) clearInterval(timer); doc.removeEventListener('error', onError, true); for (const el of [...overlays.keys()]) drop(el); host?.remove(); },
    marked: () => overlays.size,
    root: () => root,
  };
}
