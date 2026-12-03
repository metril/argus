import { beforeEach, describe, expect, it } from 'vitest';
import { fakeBrowser } from 'wxt/testing/fake-browser';
import { render } from 'preact';
import { act } from 'preact/test-utils';
import { DirectHosts } from '../ui/directhosts';

beforeEach(() => { (globalThis as any).browser = fakeBrowser; fakeBrowser.reset(); });

const stored = async () => (await fakeBrowser.storage.local.get('argusDirectHosts')).argusDirectHosts;

async function mount() {
  const root = document.createElement('div');
  await act(async () => { render(<DirectHosts />, root); });
  await act(async () => { await new Promise((r) => setTimeout(r, 0)); });
  const type = async (v: string) => { const i = root.querySelector('input')!; i.value = v; await act(async () => { i.dispatchEvent(new Event('input', { bubbles: true })); }); };
  const click = async (label: string) => { const b = [...root.querySelectorAll('button')].find((x) => x.textContent === label || x.getAttribute('aria-label') === label)!; await act(async () => { b.click(); }); };
  const submit = async () => { await act(async () => { root.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); }); };
  return { root, type, click, submit };
}

describe('DirectHosts', () => {
  it('shows the default and the explanation', async () => {
    const { root } = await mount();
    expect(root.textContent).toContain('safebrowsing.google.com');
    expect(root.textContent).toContain('without Argus filtering');
  });
  it('adds and removes a host, persisting it', async () => {
    const { root, type, submit, click } = await mount();
    await type('*.Example.com'); await submit();
    expect(root.textContent).toContain('*.example.com');
    expect(await stored()).toEqual(['safebrowsing.google.com', '*.example.com']);
    await click('Remove safebrowsing.google.com');
    expect(await stored()).toEqual(['*.example.com']);
  });
  it('rejects invalid input and restores the default', async () => {
    const { root, type, submit, click } = await mount();
    for (const bad of ['', 'https://a.com', 'a.com:8080']) { await type(bad); await submit(); expect(root.querySelector('[role=alert]')).not.toBeNull(); }
    expect(await stored()).toBeUndefined();
    await click('Remove safebrowsing.google.com');
    expect(await stored()).toEqual([]);
    await click('Restore default');
    expect(await stored()).toEqual(['safebrowsing.google.com']);
  });
});
