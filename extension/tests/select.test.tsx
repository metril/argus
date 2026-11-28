import { describe, expect, it, vi } from 'vitest';
import { render } from 'preact';
import { act } from 'preact/test-utils';
import { Select } from '../ui/select';

const opts = [{ v: 'a', l: 'Alpha' }, { v: 'b', l: 'Beta' }, { v: 'c', l: 'Gamma' }] as const;

function mount(onChange: (v: string) => void = () => {}) {
  const root = document.createElement('div');
  document.body.append(root);
  act(() => { render(<Select label="Pick" value="a" options={opts} onChange={onChange} />, root); });
  const btn = () => root.querySelector<HTMLButtonElement>('button[role=combobox]')!;
  const key = (k: string) => act(() => { btn().dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true })); });
  return { root, btn, key };
}

describe('Select', () => {
  it('Home and End skip disabled options', () => {
    const root = document.createElement('div'); document.body.append(root);
    const o = [{ v: 'a', l: 'A', disabled: true }, { v: 'b', l: 'B' }, { v: 'c', l: 'C' }, { v: 'd', l: 'D', disabled: true }];
    act(() => { render(<Select label="P" value="b" options={o} onChange={() => {}} />, root); });
    const btn = root.querySelector<HTMLButtonElement>('button[role=combobox]')!;
    const key = (k: string) => act(() => { btn.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true })); });
    key('ArrowDown'); key('End');
    expect(btn.getAttribute('aria-activedescendant')!.endsWith('-2')).toBe(true);
    key('Home');
    expect(btn.getAttribute('aria-activedescendant')!.endsWith('-1')).toBe(true);
    root.remove();
  });

  it('has the combobox and listbox roles and shows the current value', () => {
    const { root, btn, key } = mount();
    expect(btn().getAttribute('aria-label')).toBe('Pick');
    expect(btn().getAttribute('aria-expanded')).toBe('false');
    expect(btn().textContent).toBe('Alpha');
    key('ArrowDown');
    expect(btn().getAttribute('aria-expanded')).toBe('true');
    expect(root.querySelector('[role=listbox]')).not.toBeNull();
    expect([...root.querySelectorAll('[role=option]')].map((o) => o.getAttribute('aria-selected'))).toEqual(['true', 'false', 'false']);
    expect(btn().getAttribute('aria-activedescendant')).toBe(root.querySelectorAll('[role=option]')[0]!.id);
  });

  it('moves with the arrow keys and picks with Enter or Space', () => {
    const on = vi.fn();
    const { btn, key } = mount(on);
    key('Enter'); key('ArrowDown'); key('ArrowDown'); key('ArrowDown'); key('Enter');
    expect(on).toHaveBeenLastCalledWith('c');
    expect(btn().getAttribute('aria-expanded')).toBe('false');
    key(' '); key('Home'); key('End'); key('ArrowUp'); key(' ');
    expect(on).toHaveBeenLastCalledWith('b');
  });

  it('Escape closes the list and stops there; Escape on a closed select is left for the page', () => {
    const { btn, key } = mount();
    const seen = vi.fn();
    document.addEventListener('keydown', seen);
    key('ArrowDown');
    key('Escape');
    expect(btn().getAttribute('aria-expanded')).toBe('false');
    expect(seen).not.toHaveBeenCalledWith(expect.objectContaining({ key: 'Escape' }));
    key('Escape');
    expect(seen).toHaveBeenCalledWith(expect.objectContaining({ key: 'Escape' }));
    document.removeEventListener('keydown', seen);
  });

  it('clicking an option picks it', () => {
    const on = vi.fn();
    const { root, btn } = mount(on);
    act(() => { btn().click(); });
    act(() => { root.querySelectorAll<HTMLElement>('[role=option]')[1]!.click(); });
    expect(on).toHaveBeenCalledWith('b');
  });
});
