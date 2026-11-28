import { describe, expect, it } from 'vitest';
import { render } from 'preact';
import { act } from 'preact/test-utils';
import { RuleDialog } from '../ui/logger';
import type { LogEntry } from '../lib/api';

const row: LogEntry = {
  seq: 1, time: new Date().toISOString(), url: 'https://ads.example.net/x.js', method: 'GET', type: 'script', third_party: true,
  outcome: 'allowed', rule: null, list_id: null, list_name: null, user_rule: false, source_host: 'www.site.test',
};

describe('rule dialog controls', () => {
  it('uses radiogroups and switches, no native checkbox or radio, and keeps the generated rule in step', async () => {
    const root = document.createElement('div');
    document.body.append(root);
    await act(async () => { render(<RuleDialog row={row} onClose={() => {}} />, root); });
    expect(root.querySelectorAll('input[type=radio],input[type=checkbox],select')).toHaveLength(0);
    expect([...root.querySelectorAll('[role=radiogroup]')].map((g) => g.getAttribute('aria-label'))).toEqual(['Action', 'Scope', 'Match']);
    const rule = () => (root.querySelector('input[aria-label="Rule text"]') as HTMLInputElement).value;
    const before = rule();
    const unblock = [...root.querySelectorAll<HTMLElement>('[role=radio]')].find((b) => /Unblock/.test(b.textContent ?? ''))!;
    await act(async () => { unblock.click(); });
    expect(unblock.getAttribute('aria-checked')).toBe('true');
    expect(rule()).not.toBe(before);
    const group = root.querySelector('[role=radiogroup][aria-label="Match"]')!;
    const first = group.querySelector<HTMLElement>('[role=radio][aria-checked=true]')!;
    await act(async () => { first.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true })); });
    expect(group.querySelector('[role=radio][aria-checked=true]')).not.toBe(first);
    const imp = root.querySelector<HTMLElement>('button[role=switch][aria-label="Important"]')!;
    expect(imp.getAttribute('aria-checked')).toBe('false');
    await act(async () => { imp.click(); });
    expect(imp.getAttribute('aria-checked')).toBe('true');
    expect(rule()).toContain('important');
  });
});
