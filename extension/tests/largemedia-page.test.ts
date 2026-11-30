import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LM_MSG, runLargeMedia, bare, type LmEnv } from '../lib/largemedia-page';

let listener: (m: Record<string, unknown>) => void;
let sends: Record<string, unknown>[];
let answer: { ok?: boolean } | undefined;
let page: ReturnType<typeof runLargeMedia> | undefined;

const env = (): LmEnv => ({
  doc: document,
  trusted: () => true,
  send: async (m) => { sends.push(m); return answer; },
  listen: (f) => { listener = f; },
});
const tell = (...urls: string[]) => listener({ [LM_MSG]: 'urls', urls });
const tick = () => new Promise((r) => setTimeout(r, 0));
const buttons = () => [...(page?.root()?.querySelectorAll<HTMLButtonElement>('button') ?? [])];

function img(src: string, failed = true): HTMLImageElement {
  const i = document.createElement('img');
  i.setAttribute('src', src);
  Object.defineProperty(i, 'complete', { value: failed, configurable: true });
  Object.defineProperty(i, 'naturalWidth', { value: failed ? 0 : 10, configurable: true });
  Object.defineProperty(i, 'currentSrc', { get: () => new URL(src, 'https://a.test/').href, configurable: true });
  document.body.append(i);
  return i;
}
function video(src: string, error = true): HTMLVideoElement {
  const v = document.createElement('video');
  v.setAttribute('src', src);
  Object.defineProperty(v, 'error', { value: error ? { code: 4 } : null, configurable: true });
  Object.defineProperty(v, 'networkState', { value: error ? 3 : 2, configurable: true });
  v.load = vi.fn();
  document.body.append(v);
  return v;
}

beforeEach(() => {
  document.body.innerHTML = '';
  sends = []; answer = { ok: true };
});
afterEach(() => { page?.stop(); page = undefined; vi.restoreAllMocks() });

describe('in-page click-to-load', () => {
  it('puts a button over a failed image the proxy held back, matched without its query', async () => {
    const held = img('https://cdn.test/big.png?v=3');
    const other = img('https://cdn.test/broken.png');
    img('https://cdn.test/ok.png', false);
    page = runLargeMedia(env());
    tell('https://cdn.test/big.png');
    expect(buttons()).toHaveLength(1);
    expect(buttons()[0]!.textContent).toBe('Click to load');
    expect(page.marked()).toBe(1);
    void held; void other;
  });
  it('does not touch an image that loaded, or one that failed for another reason', () => {
    img('https://cdn.test/big.png', false);
    img('https://cdn.test/else.png');
    page = runLargeMedia(env());
    tell('https://cdn.test/big.png');
    expect(buttons()).toHaveLength(0);
  });
  it('marks a video that failed through its src or through a <source>, but not a playing one', () => {
    video('https://cdn.test/a.mp4');
    const v = document.createElement('video');
    const s = document.createElement('source'); s.setAttribute('src', 'https://cdn.test/b.mp4'); v.append(s);
    Object.defineProperty(v, 'error', { value: null }); Object.defineProperty(v, 'networkState', { value: 3 });
    document.body.append(v);
    video('https://cdn.test/c.mp4', false);
    page = runLargeMedia(env());
    tell('https://cdn.test/a.mp4', 'https://cdn.test/b.mp4', 'https://cdn.test/c.mp4');
    expect(buttons()).toHaveLength(2);
  });
  it('a click asks the background for the frame\'s page, then loads that one element again and drops its button', async () => {
    const held = img('https://cdn.test/big.png');
    const other = img('https://cdn.test/big2.png');
    const set = vi.spyOn(held, 'setAttribute');
    const setOther = vi.spyOn(other, 'setAttribute');
    page = runLargeMedia(env());
    tell('https://cdn.test/big.png', 'https://cdn.test/big2.png');
    buttons()[0]!.click();
    await tick();
    expect(sends).toEqual([{ [LM_MSG]: 'allow' }]);
    // the attribute was set again: the browser loads it again; the other element is left alone
    expect(set).toHaveBeenCalledWith('src', 'https://cdn.test/big.png');
    expect(setOther).not.toHaveBeenCalled();
    expect(page.marked()).toBe(1);
  });
  it('a click on a video loads it again with load()', async () => {
    const v = video('https://cdn.test/a.mp4');
    page = runLargeMedia(env());
    tell('https://cdn.test/a.mp4');
    buttons()[0]!.click();
    await tick();
    expect(v.load).toHaveBeenCalledTimes(1);
  });
  it('a refused click keeps the element held back and says so on the button', async () => {
    const v = video('https://cdn.test/a.mp4');
    answer = { ok: false };
    page = runLargeMedia(env());
    tell('https://cdn.test/a.mp4');
    buttons()[0]!.click();
    await tick();
    expect(v.load).not.toHaveBeenCalled();
    expect(buttons()[0]!.textContent).toBe("Can't load");
    expect(buttons()[0]!.disabled).toBe(false);
  });
  it('"Load all" loads every held-back element of the frame again and no other', () => {
    const a = video('https://cdn.test/a.mp4');
    const b = video('https://cdn.test/b.mp4');
    page = runLargeMedia(env());
    tell('https://cdn.test/a.mp4');
    listener({ [LM_MSG]: 'reload-all' });
    expect(a.load).toHaveBeenCalledTimes(1);
    expect(b.load).not.toHaveBeenCalled();
    expect(page.marked()).toBe(0);
  });
  it('an element that fails after the script started is found on its error event', async () => {
    page = runLargeMedia(env());
    tell('https://cdn.test/late.png');
    const i = img('https://cdn.test/late.png');
    i.dispatchEvent(new Event('error'));
    await tick();
    expect(buttons()).toHaveLength(1);
  });
  it('ignores messages that are not its own, and its stop removes everything', () => {
    img('https://cdn.test/big.png');
    page = runLargeMedia(env());
    listener({ other: 'urls', urls: ['https://cdn.test/big.png'] });
    expect(buttons()).toHaveLength(0);
    tell('https://cdn.test/big.png');
    expect(buttons()).toHaveLength(1);
    page.stop();
    expect(document.querySelectorAll('button')).toHaveLength(0);
    expect(document.documentElement.querySelector('div[style*="pointer-events"]')).toBeNull();
  });
  it('a click a script of the page makes is not the user\'s', async () => {
    const v = video('https://cdn.test/a.mp4');
    page = runLargeMedia({ ...env(), trusted: (ev) => ev.isTrusted });
    tell('https://cdn.test/a.mp4');
    buttons()[0]!.click();
    await tick();
    expect(sends).toEqual([]);
    expect(v.load).not.toHaveBeenCalled();
  });
  it('the buttons are in a closed shadow root: the page cannot find them, and its CSS cannot hide the host', () => {
    video('https://cdn.test/a.mp4');
    const style = document.createElement('style');
    style.textContent = 'button, div { display: none !important; opacity: 0 !important; } * { visibility: hidden !important; }';
    document.head.append(style);
    page = runLargeMedia(env());
    tell('https://cdn.test/a.mp4');
    expect(document.querySelectorAll('button')).toHaveLength(0);
    const host = [...document.documentElement.children].find((e) => e.localName === 'div' && e.getAttribute('style')?.includes('pointer-events')) as HTMLElement;
    expect(host).toBeDefined();
    expect(host.shadowRoot).toBeNull();
    expect(host.id).toBe('');
    expect(host.className).toBe('');
    // inline !important declarations: a stylesheet's !important does not win over them
    for (const k of ['display', 'visibility', 'opacity']) expect(host.style.getPropertyPriority(k)).toBe('important');
    expect(host.style.getPropertyValue('display')).toBe('block');
    expect(buttons()).toHaveLength(1);
    style.remove();
  });
  it('bare() drops the query and the fragment', () => {
    expect(bare('https://a.test/x.png?y=1#z')).toBe('https://a.test/x.png');
  });
});
