// The proxy's in-page boot script (crates/proxy-core/assets): run for real in happy-dom, built the
// way internal.rs builds it (procedural engine + AdGuard-only scriptlets + boot logic in one
// function). Kept next to the extension tests because that is where a JS runner lives.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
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

describe('friendly frames', () => {
  // A frame is a real (detached) document: the boot reaches it through the natives it captured, so a hand-made fake document cannot take part.
  // `appendChild` is recorded before the boot captures it: the text of the script is what it held when it was inserted (the boot clears it right after).
  const recorded = new Map<any, { el: any; text: string; nonce: string; r: string }>();
  const origAppend = Node.prototype.appendChild;
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn(async () => ok([])));
    recorded.clear();
    Node.prototype.appendChild = function (this: any, n: any) {
      if (n?.tagName === 'SCRIPT' && n.ownerDocument !== document) {
        recorded.set(n.ownerDocument, { el: n, text: n.textContent, nonce: n.getAttribute('nonce') ?? '', r: n.getAttribute('data-r') ?? '' });
        return n;
      }
      return origAppend.call(this, n);
    } as any;
  });
  afterEach(() => { Node.prototype.appendChild = origAppend; });

  function fakeFrame(href: string) {
    const doc: any = new DOMParser().parseFromString('<!doctype html><html><head></head><body></body></html>', 'text/html');
    const win: any = { document: doc, location: { href } };
    let view: any = null;
    const injected = () => {
      const r = recorded.get(doc);
      return r ? (view ||= { textContent: r.text, nonce: r.nonce, 'data-r': r.r }) : null;
    };
    return { win, injected, left: () => recorded.get(doc)?.el.textContent };
  }

  it('injects scriptlets, boot and the page config into about:blank, srcdoc and blob: documents', () => {
    document.head.innerHTML = '<style id="__adblock_cosmetic">.ad{display:none!important}</style>';
    boot({ f: 1, p: [{ s: '.x', a: 'hide' }], k: [0, 0, 0, 0, 'KeyX'], pn: '/__adblock__/panel.js', sw: 1 }, 'N0NCE');
    w[RT].sl = new Function('return function(){window.__sl=1}')();
    w[RT].xs = 'window.__xs=1;';
    for (const href of ['about:blank', 'about:srcdoc', 'blob:https://page.test/1']) {
      const { win, injected, left } = fakeFrame(href);
      w[RT].frame(win);
      const s = injected();
      expect(s, href).toBeTruthy();
      expect(left(), 'the token is not left in the tag').toBe('');
      const code: string = s.textContent;
      expect(() => new Function(code), href).not.toThrow();
      expect(code).toContain('function argusBoot(cfg0,nonce0,base0,css0)');
      expect(code).toContain('window.__sl=1');
      expect(code).toContain('window.__xs=1;');
      // The script nonce stays in the root realm: the frame's boot gets an empty one and no `f`.
      expect(code).not.toContain('N0NCE');
      expect(code).toMatch(/\)\(\{[^\n]*\},"",/);
      expect(code).not.toContain('"f":');
      expect(s.nonce, 'the tag itself carries it, made with the root natives').toBe('N0NCE');
      expect(code).toContain('.ad{display:none!important}');
      // The panel hotkey and the service-worker cleanup are the page's alone.
      expect(code).not.toContain('/__adblock__/panel.js');
      expect(code).not.toContain('"sw"');
      expect(code).toContain('"u":"https://page.test/p"');
      // The boot makes the runtime first; the bundles that follow find it by the frame's own name.
      expect(code.indexOf('window.__sl=1')).toBeGreaterThan(code.indexOf('function argusBoot'));
      expect(code.lastIndexOf('window.__xs=1;')).toBeGreaterThan(code.indexOf('window.__sl=1'));
      // A name of the frame's own, in its config and in the script's `data-r`; never the page's.
      expect(s['data-r']).toMatch(/^[a-z][a-z0-9]{10}$/);
      expect(s['data-r']).not.toBe(RT);
      expect(code).toContain(`"r":"${s['data-r']}"`);
      expect(code).not.toContain(RT);
    }
  });

  it('a child runtime has no `frame`, and the root hooks the frame realm itself, so a nested frame gets an empty nonce', () => {
    boot({ f: 1 }, 'N0NCE');
    // A frame realm: its own iframe prototype with native-looking getters and a document that takes listeners.
    const mk = (href: string) => {
      const f = fakeFrame(href);
      const gwNative = function (this: any) { return this.__w; };
      const proto: any = {};
      Object.defineProperty(proto, 'contentWindow', { get: gwNative, configurable: true, enumerable: true });
      Object.defineProperty(proto, 'contentDocument', { get() { return this.__w?.document; }, configurable: true, enumerable: true });
      f.win.HTMLIFrameElement = { prototype: proto };
      return { ...f, proto };
    };
    const a = mk('about:srcdoc');
    w[RT].frame(a.win);
    const code: string = a.injected().textContent;
    expect(code).not.toContain('N0NCE');
    // The root installed its hooks into the frame realm (the frame's own boot has no `f`).
    expect(Object.getOwnPropertyDescriptor(a.proto, 'contentWindow')!.get!.toString()).toContain('native code');
    const inner = mk('about:srcdoc');
    const el: any = Object.create(a.proto);
    el.__w = inner.win;
    void el.contentWindow;
    const innerCode: string = inner.injected().textContent;
    expect(innerCode).not.toContain('N0NCE');
    expect(innerCode).toMatch(/\)\(\{[^\n]*\},"",/);
    // The child's boot, run for real, makes a runtime that cannot take frames.
    const fc = JSON.parse(/\)\((\{[^\n]*\}),"",/.exec(code)![1]!);
    expect(fc.f).toBeUndefined();
    argusBoot(fc, '');
    expect(typeof w[fc.r].run).toBe('function');
    expect(w[fc.r].frame).toBeUndefined();
  });

  it('ignores a runtime forged by DOM clobbering', () => {
    // Markup can make window[RT] an element whose properties it controls.
    const forged: any = document.createElement('a');
    forged.sl = 'x:1/(window.__pwn=1)';
    forged.xs = 'window.__pwn=1;';
    w[RT] = forged;
    boot({ f: 1 });
    expect(w[RT]).not.toBe(forged);
    const a = fakeFrame('about:blank');
    w[RT].frame(a.win);
    expect(a.injected().textContent).not.toContain('__pwn');
  });

  it('re-injects a reused window whose document was replaced, under the window\'s one name', () => {
    boot({ f: 1 });
    const a = fakeFrame('about:blank');
    w[RT].frame(a.win);
    const b = fakeFrame('about:srcdoc');
    a.win.document = b.win.document;
    w[RT].frame(a.win);
    expect(b.injected()).toBeTruthy();
    // The window keeps its name (the scriptlets' once-per-window guard is keyed by it); another window gets another.
    expect(b.injected()['data-r']).toBe(a.injected()['data-r']);
    const c = fakeFrame('about:blank');
    w[RT].frame(c.win);
    expect(c.injected()['data-r']).not.toBe(a.injected()['data-r']);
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
    const a = fakeFrame('about:blank');
    w[RT].frame(a.win);
    const first = a.injected();
    w[RT].frame(a.win);
    expect(a.injected()).toBe(first);
    const real = fakeFrame('https://ads.example/frame.html');
    w[RT].frame(real.win);
    expect(real.injected()).toBeNull();
    const cross: any = { get document() { throw new Error('SecurityError'); } };
    expect(() => w[RT].frame(cross)).not.toThrow();
  });

  it('wraps contentWindow / contentDocument so a frame is reached already injected', () => {
    boot({ f: 1 });
    const iframe = document.createElement('iframe');
    document.body.appendChild(iframe);
    const proto = HTMLIFrameElement.prototype;
    expect(Object.getOwnPropertyDescriptor(proto, 'contentWindow')!.get!.toString()).toContain('native code');
    expect(Object.getOwnPropertyDescriptor(proto, 'contentDocument')!.get!.toString()).toContain('native code');
    expect(() => iframe.contentWindow).not.toThrow();
  });
});
