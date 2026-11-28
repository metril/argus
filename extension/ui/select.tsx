import { useEffect, useId, useRef, useState } from 'preact/hooks';

export interface SelectOption<T extends string> { v: T; l: string; disabled?: boolean }

/** The extension's own dropdown: a combobox button that opens a listbox. Arrow keys, Home/End, Enter or Space, Escape and Tab work as in a native select. */
export function Select<T extends string>({ label, value, options, onChange, cls = '', id: fid, disabled }: {
  label: string; value: T; options: readonly SelectOption<T>[]; onChange: (v: T) => void; cls?: string; id?: string; disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [act, setAct] = useState(0);
  const [pos, setPos] = useState('');
  const id = useId();
  const root = useRef<HTMLDivElement>(null);
  const btn = useRef<HTMLButtonElement>(null);
  const idx = Math.max(0, options.findIndex((o) => o.v === value));
  // The list is fixed to the viewport, so a scrolling or clipping parent (the popup) never cuts it off; it flips up when there is no room below.
  const show = () => {
    const r = btn.current?.getBoundingClientRect();
    if (r) {
      const below = innerHeight - r.bottom - 12, above = r.top - 12;
      const up = below < 160 && above > below;
      const room = Math.max(96, Math.min(240, up ? above : below));
      setPos(`left:${r.left}px;min-width:${r.width}px;max-height:${room}px;${up ? `bottom:${innerHeight - r.top + 4}px` : `top:${r.bottom + 4}px`}`);
    }
    setAct(idx); setOpen(true);
  };
  const pick = (i: number) => { const o = options[i]; if (!o || o.disabled) return; onChange(o.v); setOpen(false); btn.current?.focus(); };
  const step = (from: number, d: 1 | -1) => { let i = from + d; while (i >= 0 && i < options.length && options[i]!.disabled) i += d; return i >= 0 && i < options.length ? i : from; };

  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => { if (!root.current?.contains(e.target as Node)) setOpen(false); };
    const close = (e: Event) => { if (!(e.target instanceof Node && root.current?.contains(e.target))) setOpen(false); };
    document.addEventListener('mousedown', away);
    addEventListener('resize', close); addEventListener('scroll', close, true);
    return () => { document.removeEventListener('mousedown', away); removeEventListener('resize', close); removeEventListener('scroll', close, true); };
  }, [open]);
  useEffect(() => { if (open) document.getElementById(`${id}-${act}`)?.scrollIntoView?.({ block: 'nearest' }); }, [open, act]);

  const key = (e: KeyboardEvent) => {
    if (!open) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') { e.preventDefault(); show(); }
      return;
    }
    if (e.key === 'ArrowDown') { e.preventDefault(); setAct(step(act, 1)); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setAct(step(act, -1)); }
    else if (e.key === 'Home') { e.preventDefault(); setAct(step(-1, 1)); }
    else if (e.key === 'End') { e.preventDefault(); setAct(step(options.length, -1)); }
    else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(act); }
    else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); setOpen(false); }
    else if (e.key === 'Tab') setOpen(false);
  };

  return (
    <div class={`sel ${cls}`.trim()} ref={root}>
      <button
        ref={btn} type="button" class="sel-b" disabled={disabled} {...(fid ? { id: fid } : {})} role="combobox" aria-label={label} aria-haspopup="listbox" aria-expanded={open}
        aria-controls={`${id}-l`} {...(open ? { 'aria-activedescendant': `${id}-${act}` } : {})}
        onClick={() => (open ? setOpen(false) : show())} onKeyDown={key}
      >{options[idx]?.l ?? ''}</button>
      {open && (
        <ul class="sel-l" role="listbox" id={`${id}-l`} aria-label={label} style={pos}>
          {options.map((o, i) => (
            <li key={o.v} id={`${id}-${i}`} role="option" data-value={o.v} aria-selected={i === idx} {...(o.disabled ? { 'aria-disabled': true } : {})} class={i === act ? 'act' : ''}
              onMouseEnter={() => setAct(i)} onMouseDown={(e) => e.preventDefault()} onClick={() => pick(i)}>{o.l}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
