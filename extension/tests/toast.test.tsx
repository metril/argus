import { afterEach, describe, expect, it, vi } from 'vitest';
import { render } from 'preact';
import { act } from 'preact/test-utils';
import { clearToasts, toast, ToastHost } from '../ui/cookies/kit';

afterEach(() => act(() => clearToasts()));

describe('toasts', () => {
  it('toasts with an Undo are never replaced: two deletes keep two toasts, each Undo runs its own', () => {
    const root = document.createElement('div'); document.body.append(root);
    act(() => { render(<ToastHost />, root); });
    const a = vi.fn(), b = vi.fn();
    act(() => { toast('Deleted 1 cookie', a); toast('Deleted 1 cookie', b); });
    const ts = () => [...root.querySelectorAll<HTMLElement>('.toast')];
    expect(ts().length).toBe(2);
    act(() => { ts()[0]!.querySelector<HTMLElement>('.tu')!.click(); });
    expect(a).toHaveBeenCalledTimes(1); expect(b).not.toHaveBeenCalled();
    expect(ts().length).toBe(1);
    act(() => { ts()[0]!.querySelector<HTMLElement>('.tu')!.click(); });
    expect(b).toHaveBeenCalledTimes(1);
    // a plain toast does not replace an Undo toast with the same text either
    act(() => { toast('Same', a); toast('Same'); });
    expect(ts().length).toBe(2);
    root.remove();
  });

  it('a toast with the same text replaces the one on screen; different text stacks', () => {
    const root = document.createElement('div'); document.body.append(root);
    act(() => { render(<ToastHost />, root); });
    act(() => { toast('Snapshot saved'); toast('Snapshot saved'); });
    expect(root.querySelectorAll('.toast').length).toBe(1);
    act(() => { toast('Deleted 2 cookies'); });
    expect([...root.querySelectorAll('.toast')].map((t) => t.textContent)).toEqual(['Snapshot saved', 'Deleted 2 cookies']);
    root.remove();
  });
});
