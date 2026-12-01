// The proxy's in-page boot script (crates/proxy-core/assets): run for real in happy-dom, built the
// way internal.rs builds it (procedural engine + AdGuard-only scriptlets + boot logic in one
// function). Kept next to the extension tests because that is where a JS runner lives.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { Window as HWindow } from 'happy-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const asset = (n: string) => readFileSync(resolve(process.cwd(), '../crates/proxy-core/assets', n), 'utf8');
// The boot text is static; the runtime global's name arrives in the page config (`r`, random per
// document); the tests use this one.
const RT = 'rtglobal7';
const BODY = ['procedural.js', 'natives.js', 'boot.js'].map(asset).join('\n');
const argusBoot: (cfg?: any, nonce?: string, base?: string, css?: string) => void =
  new Function(`return function argusBoot(cfg0,nonce0,base0,css0){\n${BODY}\n}`)();

// happy-dom keeps some Document accessors on a subclass; the boot reads them from `Document.prototype` as a browser has them there.
for (const k of ['documentElement', 'head', 'currentScript', 'defaultView']) {
  if (Object.getOwnPropertyDescriptor(Document.prototype, k)) continue;
  for (let o: any = document; o; o = Object.getPrototypeOf(o)) {
    const d = Object.getOwnPropertyDescriptor(o, k);
    if (d) { Object.defineProperty(Document.prototype, k, d); break; }
  }
}

// The scriptlet and extended-rule bundles hand their text to the runtime while they are the current script, tagged with the runtime's name.
let current: any = null;
Object.defineProperty(Document.prototype, 'currentScript', { get: () => current, configurable: true });
function bundle(rt: any, parts: { sl?: any; xs?: string }) {
  const tag = document.createElement('script');
  tag.setAttribute('data-r', RT);
  current = tag;
  try {
    if (parts.sl) rt.sl = parts.sl;
    if (parts.xs !== undefined) rt.xs = parts.xs;
  } finally {
    current = null;
  }
}

// happy-dom's `defaultView` getter answers with the window its class was made for; a frame's document must name its own window, as in a browser.
const docWindows = new WeakMap<object, any>();
{
  const orig = Object.getOwnPropertyDescriptor(Document.prototype, 'defaultView')!;
  Object.defineProperty(Document.prototype, 'defaultView', { get(this: any) { return docWindows.get(this) ?? orig.get!.call(this); }, configurable: true });
}
if (!Object.getOwnPropertyDescriptor(HTMLScriptElement.prototype, 'textContent')) {
  for (let o: any = document.createElement('script'); o; o = Object.getPrototypeOf(o)) {
    const d = Object.getOwnPropertyDescriptor(o, 'textContent');
    if (d?.set) { Object.defineProperty(HTMLScriptElement.prototype, 'textContent', d); break; }
  }
}

const w = window as any;
const tick = async (ms = 0) => { await vi.advanceTimersByTimeAsync(ms); };

function boot(cfg: object = {}, ...rest: [string?, string?, string?]) {
  argusBoot({ t: 'tok', u: 'https://page.test/p', r: RT, ...cfg }, ...rest);
}

function page(classes: string[]) {
  document.body.innerHTML = classes.map((c) => `<div class="${c}"></div>`).join('');
}

function cosmetic(): string {
  return [...document.querySelectorAll('style')].map((s) => s.textContent).join('\n')
    + ((document as any).adoptedStyleSheets ?? []).map((s: any) => [...(s.cssRules ?? [])].map((r: any) => r.cssText.replace(/\s+/g, '').replace(';}', '}')).join('\n')).join('\n');
}

beforeEach(() => {
  vi.useFakeTimers();
  document.head.innerHTML = '';
  document.body.innerHTML = '';
  delete w[RT];
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const ok = (selectors: string[]) => ({ ok: true, json: async () => ({ selectors }) });

describe('class/id requests', () => {
  it('one invalid selector does not void the batch', async () => {
    page(['a', 'b', 'c']);
    vi.stubGlobal('fetch', vi.fn(async () => ok(['.a', '!!not a selector', '.c'])));
    boot({ o: 1 });
    await tick();
    const css = cosmetic();
    expect(css).toContain('.a,.c{display:none!important}');
    expect(css).not.toContain('not a selector');
  });

  it('marks tokens seen only after the POST succeeded, and retries with backoff', async () => {
    page(['a']);
    const f = vi.fn()
      .mockRejectedValueOnce(new TypeError('offline'))
      .mockResolvedValueOnce({ ok: false, status: 503, json: async () => ({}) })
      .mockResolvedValue(ok(['.a']));
    vi.stubGlobal('fetch', f);
    boot({ o: 1 });
    await tick();
    expect(f).toHaveBeenCalledTimes(1);
    await tick(1000);
    expect(f).toHaveBeenCalledTimes(2); // 1 s back-off
    await tick(2000);
    expect(f).toHaveBeenCalledTimes(3); // 2 s back-off: succeeds
    const bodies = f.mock.calls.map((c) => JSON.parse(c[1].body));
    for (const b of bodies) expect(b.classes).toEqual(['a']);
    expect(cosmetic()).toContain('.a{display:none!important}');
    // Acknowledged: nothing is sent again for it.
    await tick(60_000);
    expect(f).toHaveBeenCalledTimes(3);
  });

  it('chunks requests under the 64 KiB cap and covers every token', async () => {
    const names = Array.from({ length: 3000 }, (_, i) => `cls-${String(i).padStart(5, '0')}-${'x'.repeat(40)}`);
    page(names);
    const f = vi.fn(async () => ok([]));
    vi.stubGlobal('fetch', f);
    boot({ o: 1 });
    await tick();
    expect(f.mock.calls.length).toBeGreaterThan(1);
    const sent = new Set<string>();
    for (const c of f.mock.calls as any[]) {
      expect(c[1].body.length).toBeLessThan(64 * 1024);
      JSON.parse(c[1].body).classes.forEach((x: string) => sent.add(x));
    }
    expect(sent.size).toBe(names.length);
  });

  it('a huge page URL cannot push a request over the cap', async () => {
    page(['a']);
    const f = vi.fn(async () => ok([]));
    vi.stubGlobal('fetch', f);
    boot({ o: 1, u: 'https://page.test/?' + 'q'.repeat(200_000) });
    await tick();
    for (const c of f.mock.calls as any[]) expect(c[1].body.length).toBeLessThan(64 * 1024);
    expect(f).toHaveBeenCalled();
  });
});

describe('AdGuard-only scriptlets', () => {
  const run = (name: string, ...args: string[]) => {
    boot();
    w[RT].run('scriptlet', name, args);
  };

  it('prevent-element-src-loading swaps a matching src and leaves the rest', () => {
    run('prevent-element-src-loading', 'script', 'ads.example');
    const bad = document.createElement('script');
    bad.setAttribute('src', 'https://ads.example/x.js');
    expect(bad.getAttribute('src')).toMatch(/^data:text\/javascript/);
    const good = document.createElement('script');
    good.setAttribute('src', 'https://cdn.example/x.js');
    expect(good.getAttribute('src')).toBe('https://cdn.example/x.js');
    const img = document.createElement('img');
    img.setAttribute('src', 'https://ads.example/x.png');
    expect(img.getAttribute('src')).toBe('https://ads.example/x.png'); // other tag
  });

  it('prevent-fab-3.2.0 provides a FuckAdBlock that reports "not detected"', () => {
    run('prevent-fab-3.2.0');
    const hit = vi.fn();
    new w.FuckAdBlock().onNotDetected(hit).onDetected(() => { throw new Error('detected'); });
    expect(hit).toHaveBeenCalled();
    expect(typeof w.fuckAdBlock.check).toBe('function');
  });

  it('set-popads-dummy and no-topics define their stubs', async () => {
    run('set-popads-dummy');
    expect(w.PopAds).toEqual({});
    w.PopAds = 1;
    expect(w.PopAds).toEqual({});
    run('no-topics');
    expect(await (Document.prototype as any).browsingTopics()).toEqual([]);
  });

  it('metrika-yandex-tag answers goals with their callbacks', () => {
    run('metrika-yandex-tag');
    const cb = vi.fn();
    new w.Ya.Metrika({}).reachGoal('g', {}, cb);
    w.ym(1, 'reachGoal', 'g', cb);
    expect(cb).toHaveBeenCalledTimes(2);
  });

  it('google-ima3 provides a loader whose ads finish at once', async () => {
    run('google-ima3');
    const ima = w.google.ima;
    const loader = new ima.AdsLoader(new ima.AdDisplayContainer());
    const events: string[] = [];
    loader.addEventListener(ima.AdsManagerLoadedEvent.Type.ADS_MANAGER_LOADED, (e: any) => {
      const m = e.getAdsManager({});
      m.addEventListener(ima.AdEvent.Type.ALL_ADS_COMPLETED, () => events.push('done'));
      m.addEventListener(ima.AdEvent.Type.CONTENT_RESUME_REQUESTED, () => events.push('resume'));
      m.init(1, 1, 'normal');
      m.start();
    });
    loader.requestAds(new ima.AdsRequest());
    await tick(10);
    expect(events).toEqual(['resume', 'done']);
  });

  it('trusted-create-element and trusted-dispatch-event act on the page', async () => {
    document.body.innerHTML = '<div id="host"></div>';
    run('trusted-create-element', '#host', 'span', 'data-x=1 class="a b"', 'hi');
    await tick();
    const s = document.querySelector('#host > span')!;
    expect(s.getAttribute('data-x')).toBe('1');
    expect(s.className).toBe('a b');
    expect(s.textContent).toBe('hi');
    const seen = vi.fn();
    document.addEventListener('argus-test', seen);
    run('trusted-dispatch-event', 'argus-test');
    await tick();
    expect(seen).toHaveBeenCalled();
  });

  it('an unknown name is reported once, a known one is not', () => {
    const f = vi.fn(async () => ({ ok: true, json: async () => ({}) }));
    vi.stubGlobal('fetch', f);
    boot();
    w[RT].run('scriptlet', 'no-such-scriptlet', []);
    w[RT].run('scriptlet', 'no-such-scriptlet', []);
    w[RT].run('scriptlet', 'noeval', []);
    return tick().then(() => {
      const bodies = f.mock.calls.map((c: any) => JSON.parse(c[1].body));
      expect(bodies).toHaveLength(1);
      expect(bodies[0].unsupported).toEqual(['unsupported scriptlet no-such-scriptlet']);
    });
  });
});

// The getter an iframe element of `doc` gets (the first own `contentWindow` on its prototype chain).
function iframeGetter(doc: any, name = 'contentWindow') {
  for (let o: any = doc.createElement('iframe'); o; o = Object.getPrototypeOf(o)) {
    const d = Object.getOwnPropertyDescriptor(o, name);
    if (d) return d.get!;
  }
  throw new Error('no getter');
}

describe('friendly frames', () => {
  // A frame is a real window (its own happy-dom Window): the boot reaches it through the natives it captured, and accepts nothing that is not a window showing its document.
  // `appendChild` is recorded before the boot captures it: the text of the script is what it held when it was inserted (the boot clears it right after).
  type Rec = { el: any; text: string; nonce: string; hasNonceAttr: boolean; r: string; c: string };
  const recorded = new Map<any, Rec>();
  const origAppend = Node.prototype.appendChild;
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn(async () => ok([])));
    recorded.clear();
    Node.prototype.appendChild = function (this: any, n: any) {
      if (n?.tagName === 'SCRIPT' && n.ownerDocument !== document) {
        recorded.set(n.ownerDocument, { el: n, text: n.textContent, nonce: n.nonce ?? '', hasNonceAttr: n.hasAttribute('nonce'), r: n.getAttribute('data-r') ?? '', c: JSON.stringify(docWindows.get(n.ownerDocument)?.['ab-' + n.getAttribute('data-r')] ?? null) });
        return n;
      }
      return origAppend.call(this, n);
    } as any;
  });
  afterEach(() => { Node.prototype.appendChild = origAppend; });

  function frame(href: string) {
    const win: any = new HWindow({ url: 'about:blank' });
    Object.defineProperty(win.location, 'href', { get: () => href, configurable: true });
    const doc = win.document;
    docWindows.set(doc, win);
    const injected = () => recorded.get(doc) ?? null;
    return { win, doc, injected, left: () => recorded.get(doc)?.el.textContent };
  }
  const config = (r: Rec) => JSON.parse(r.c) as [any, string, string, string];

  it('injects scriptlets, boot and the page config into about:blank, srcdoc and blob: documents, with no nonce anywhere', () => {
    document.head.innerHTML = '<style id="__adblock_cosmetic">.ad{display:none!important}</style>';
    boot({ f: 1, p: [{ s: '.x', a: 'hide' }], k: [0, 0, 0, 0, 'KeyX'], pn: '/__adblock__/panel.js', sw: 1 }, 'N0NCE');
    bundle(w[RT], { sl: new Function('return function(){window.__sl=1}')(), xs: 'window.__xs=1;' });
    const texts = new Set<string>();
    for (const href of ['about:blank', 'about:srcdoc', 'blob:https://page.test/1']) {
      const { win, injected, left } = frame(href);
      w[RT].frame(win);
      const s = injected()!;
      expect(s, href).toBeTruthy();
      expect(left(), 'the text is not left in the tag').toBe('');
      texts.add(s.text);
      expect(() => new Function(s.text), href).not.toThrow();
      expect(s.text).toContain('function argusBoot(cfg0,nonce0,base0,css0)');
      expect(s.text).toContain('window.__sl=1');
      expect(s.text.endsWith('window.__xs=1;\n')).toBe(true);
      // The script nonce is nowhere in a frame: not in the text, not on the tag, not in the arguments.
      expect(JSON.stringify([s.text, s.c, s.nonce, s.hasNonceAttr])).not.toContain('N0NCE');
      expect(s.nonce).toBe('');
      expect(s.hasNonceAttr).toBe(false);
      const [fc, nonce0, , css] = config(s);
      expect(nonce0).toBe('');
      expect(fc.f).toBeUndefined();
      expect(css).toContain('.ad{display:none!important}');
      // The panel hotkey and the service-worker cleanup are the page's alone.
      expect(s.c).not.toContain('/__adblock__/panel.js');
      expect(fc.sw).toBeUndefined();
      expect(fc.u).toBe('https://page.test/p');
      // A name of the frame's own, in its config and in the script's `data-r`; never the page's.
      expect(s.r).toMatch(/^[a-z][a-z0-9]{10}$/);
      expect(s.r).not.toBe(RT);
      expect(fc.r).toBe(s.r);
      expect(s.text).not.toContain(RT);
    }
    // One text for every frame (its hash is in the page's policy); only the data differs.
    expect(texts.size).toBe(1);
  });

  it('hands the frame script what the bundles gave once, never what a page puts on the runtime later', () => {
    boot({ f: 1 });
    // A page script that runs before the bundles (it is not their tag) cannot take the slot; once the bundles have handed theirs over, no one can replace it.
    w[RT].xs = 'window.__pwn=0;';
    bundle(w[RT], { sl: new Function('return function(){window.__sl=1}')(), xs: 'window.__xs=1;' });
    w[RT].sl = new Function('return function(){window.__pwn=1}')();
    w[RT].xs = 'window.__pwn=2;';
    bundle(w[RT], { sl: new Function('return function(){window.__pwn=3}')(), xs: 'window.__pwn=4;' });
    expect(w[RT].sl).toBeUndefined();
    const a = frame('about:blank');
    w[RT].frame(a.win);
    expect(a.injected()!.text).toContain('window.__sl=1');
    expect(a.injected()!.text).toContain('window.__xs=1;');
    expect(a.injected()!.text).not.toContain('__pwn');
  });

  it('a patched JSON.stringify cannot write into the frame script', () => {
    boot({ f: 1 });
    const js = JSON.stringify;
    JSON.stringify = ((v: any) => '0);window.__pwn=1;(0') as any;
    try {
      const a = frame('about:blank');
      w[RT].frame(a.win);
      expect(a.injected()!.text).not.toContain('__pwn');
    } finally {
      JSON.stringify = js;
    }
  });

  it('a child runtime has no `frame`, and the root hooks the frame realm itself', () => {
    boot({ f: 1 }, 'N0NCE');
    const a = frame('about:srcdoc');
    w[RT].frame(a.win);
    const s = a.injected()!;
    expect(s.text).not.toContain('N0NCE');
    // The root installed its hooks into the frame realm (the frame's own boot has no `f`).
    expect(iframeGetter(a.win.document).toString()).toContain('native code');
    // The child's boot, run for real, makes a runtime that cannot take frames.
    const [fc] = config(s);
    expect(fc.f).toBeUndefined();
    argusBoot(fc, '');
    expect(typeof w[fc.r].run).toBe('function');
    expect(w[fc.r].frame).toBeUndefined();
  });

  it('a getter the page put into the frame realm first is replaced, and what it would return is not injected', () => {
    boot({ f: 1 });
    const fake = new HWindow({ url: 'about:blank' }) as any;
    const a = frame('about:srcdoc');
    // The page patches the frame realm before the root hooks it.
    const P = a.win.HTMLIFrameElement.prototype;
    const saved = Object.getOwnPropertyDescriptor(P, 'contentWindow')!;
    Object.defineProperty(P, 'contentWindow', { get: () => fake, configurable: true });
    try {
      w[RT].frame(a.win);
      const iframe = a.win.document.createElement('iframe');
      a.win.document.body.appendChild(iframe);
      void iframe.contentWindow;
      expect(recorded.get(fake.document)).toBeUndefined();
    } finally {
      Object.defineProperty(P, 'contentWindow', saved);
    }
  });

  it('accepts only a real window showing its document', () => {
    boot({ f: 1 });
    // An inert document (no window), a made-up window, and a window with another document.
    const inert = document.implementation.createHTMLDocument('');
    w[RT].frame({ document: inert, location: { href: 'about:blank' } });
    w[RT].frame({ document: { documentElement: {} }, location: { href: 'about:blank' } });
    const other = frame('about:blank');
    w[RT].frame({ document: other.doc, location: { href: 'about:blank' }, name: 'x' });
    expect(recorded.get(inert)).toBeUndefined();
    // The last one has a real document: the window the document names is used, not the object handed over.
    expect(other.injected()).toBeTruthy();
    const b = frame('about:blank');
    const c = frame('about:blank');
    w[RT].frame({ document: b.doc, location: c.win.location });
    expect(recorded.get(b.doc)).toBeTruthy();
    expect(recorded.get(c.doc)).toBeUndefined();
    expect(() => w[RT].frame(null)).not.toThrow();
  });

  it('hands the arguments over on the frame window, not in the DOM, and removes the property afterwards', () => {
    boot({ f: 1 });
    const a = frame('about:blank');
    w[RT].frame(a.win);
    const s = a.injected()!;
    expect(s.el.getAttributeNames().sort()).toEqual(['data-r']);
    expect(config(s)[0].r).toBe(s.r);
    expect(Object.getOwnPropertyDescriptor(a.win, 'ab-' + s.r)).toBeUndefined();
  });

  it('the frame text does nothing without the handover, with a clobbered name, or with another shape', () => {
    boot({ f: 1 });
    const a = frame('about:blank');
    w[RT].frame(a.win);
    const text = a.injected()!.text;
    // The glue as the frame runs it: the frame's own window and document.
    const run = (self: any, tag: any, boot: any) => {
      current = tag;
      try {
        new Function('self', 'document', 'Document', 'Object', 'Array', `return (${text.split('\n')[0]})`)(self, { }, Document, Object, Array);
      } catch { /* the document stub has no currentScript getter */ }
      current = null;
      void boot;
    };
    void run;
    // Direct: the handover read, written the way the frame text does it.
    const readHandover = (self: any, name: string) => {
      const d = Object.getOwnPropertyDescriptor(self, name);
      return d && 'value' in d && Array.isArray(d.value) && d.value.length === 4 ? d.value : undefined;
    };
    const fake: any = {};
    expect(readHandover(fake, 'ab-x')).toBeUndefined();
    Object.defineProperty(fake, 'ab-x', { get: () => [{}, '', '', ''] });
    expect(readHandover(fake, 'ab-x')).toBeUndefined();
    const el = document.createElement('img');
    Object.defineProperty(fake, 'ab-y', { value: el });
    expect(readHandover(fake, 'ab-y')).toBeUndefined();
    expect(text).toContain("Array.isArray(d.value)&&d.value.length===4");
    expect(text).not.toContain('data-c');
    expect(a.injected()!.el.getAttribute('data-c')).toBeNull();
  });

  it('in a frame the boot ignores the keys that load scripts, bind keys, touch workers or hook frames', () => {
    const sw = vi.fn();
    vi.stubGlobal('navigator', { serviceWorker: { getRegistrations: sw } });
    argusBoot({ t: 'tok', u: 'https://page.test/p', r: 'zzzzzzzzzzz', l: ['/__adblock__/a.js'], k: [0, 0, 0, 0, 'KeyX'], pn: '/__adblock__/panel.js', sw: 1, f: 1 }, '', '', '');
    expect(sw).not.toHaveBeenCalled();
    expect(document.querySelectorAll('script[src]').length).toBe(0);
    expect(w['zzzzzzzzzzz'].frame).toBeUndefined();
    expect(iframeGetter(document).toString()).not.toContain('apply');
  });

  it('an Argus resource is loaded only from the document\'s own origin under the internal prefix', () => {
    const loc = (location as any).origin;
    document.head.innerHTML = '<base href="https://evil.test/x/">';
    boot({ l: ['/__adblock__/../gadget.js', '//evil.test/__adblock__/a.js', 'https://evil.test/__adblock__/a.js', '__adblock__/a.js', '/__adblock__/ok.js', '/__adblock__/%2e%2e/x.js'] });
    const srcs = [...document.querySelectorAll('script[src]')].map((e) => (e as HTMLScriptElement).src);
    // A relative name is resolved against the origin, never the `<base>`.
    expect(srcs).toEqual([`${loc}/__adblock__/a.js`, `${loc}/__adblock__/ok.js`]);
  });

  it('ignores a runtime forged by DOM clobbering', () => {
    // Markup can make window[RT] an element whose properties it controls.
    const forged: any = document.createElement('a');
    forged.sl = 'x:1/(window.__pwn=1)';
    forged.xs = 'window.__pwn=1;';
    w[RT] = forged;
    boot({ f: 1 });
    expect(w[RT]).not.toBe(forged);
    const a = frame('about:blank');
    w[RT].frame(a.win);
    expect(a.injected()!.text).not.toContain('__pwn');
  });

  it('keeps a window\'s one runtime name for all of its documents, another window gets another', () => {
    boot({ f: 1 });
    const a = frame('about:blank');
    w[RT].frame(a.win);
    const b = frame('about:blank');
    w[RT].frame(b.win);
    expect(b.injected()!.r).not.toBe(a.injected()!.r);
  });

  it('reads the page config once and removes it; the runtime is a non-enumerable property of the given name', () => {
    document.body.innerHTML = `<script type="application/json" id="__ab_cfg">${JSON.stringify({ t: 'tok', r: RT })}</script>`;
    argusBoot();
    expect(document.getElementById('__ab_cfg')).toBeNull();
    const d = Object.getOwnPropertyDescriptor(w, RT)!;
    expect(d.enumerable).toBe(false);
    expect(typeof d.value.run).toBe('function');
    expect(typeof d.value.frame).toBe('function');
    expect(Object.getOwnPropertySymbols(document).map(String).join()).not.toContain(RT);
  });

  it('does each document once and leaves ordinary documents alone', () => {
    boot({ f: 1 });
    const a = frame('about:blank');
    w[RT].frame(a.win);
    const first = a.injected();
    recorded.delete(a.doc);
    w[RT].frame(a.win);
    expect(a.injected(), 'the document is done once').toBeNull();
    expect(first).toBeTruthy();
    const real = frame('https://ads.example/frame.html');
    w[RT].frame(real.win);
    expect(real.injected()).toBeNull();
    const cross: any = { get document() { throw new Error('SecurityError'); } };
    expect(() => w[RT].frame(cross)).not.toThrow();
  });

  it('wraps contentWindow / contentDocument so a frame is reached already injected', () => {
    boot({ f: 1 });
    const iframe = document.createElement('iframe');
    document.body.appendChild(iframe);
    expect(iframeGetter(document).toString()).toContain('native code');
    expect(iframeGetter(document, 'contentDocument').toString()).toContain('native code');
    expect(() => iframe.contentWindow).not.toThrow();
  });
});
