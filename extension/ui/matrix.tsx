import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { commitMatrix, fetchMatrix, putMatrixCell, revertMatrix, type Call, type Settings } from '../lib/api';
import { cellBody, cellText, cellView, groupHosts, nextAction, rowLabel, splitRows, type Column, type Matrix, type MatrixRow } from '../lib/matrix';
import { registrableDomain } from '../lib/stats';

export interface MatrixState {
  m: Matrix | undefined;
  failed: boolean;
  busy: boolean;
  click(row: MatrixRow, col: Column): void;
  commit(): void;
  revert(): void;
}

/**
 * The dynamic filtering matrix of `site` for the device's profile (`profile`: undefined while it is
 * being asked, null when it cannot be told: nothing is read or written then). Edits go to the
 * session layer and are live at once; the padlock makes them permanent.
 */
export function useMatrix(settings: Settings | null, profile: string | null | undefined, site: string, hosts: readonly string[], onScope: () => void): MatrixState {
  const [m, setM] = useState<Matrix>();
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const key = hosts.join(',');
  const mine = useRef('');
  mine.current = `${profile}\n${site}`;
  useEffect(() => {
    const ac = new AbortController();
    setFailed(false);
    if (!settings?.token || !profile || !site) { setM(undefined); return; }
    void fetchMatrix(settings, profile, site, hosts, ac.signal).then((r) => {
      if (ac.signal.aborted) return;
      if (r.ok) setM(r.value); else { setFailed(true); if (r.scope) onScope(); }
    });
    return () => ac.abort();
  }, [settings?.argusUrl, settings?.token, profile, site, key]);
  const run = useCallback(async (call: () => Promise<Call<Matrix>>) => {
    const was = mine.current;
    setBusy(true); setFailed(false);
    const r = await call();
    setBusy(false);
    if (mine.current !== was) return;
    if (r.ok) setM(r.value); else { setFailed(true); if (r.scope) onScope(); }
  }, []);
  const ready = !!settings?.token && !!profile && !!site;
  return {
    m, failed, busy,
    click: (row, col) => {
      if (!ready || !m || busy) return;
      const cell = col === 'global' ? row.global : row.local;
      void run(() => putMatrixCell(settings!, profile!, cellBody(m, row, col, nextAction(cell.own), hosts)));
    },
    commit: () => { if (ready && !busy) void run(() => commitMatrix(settings!, profile!, site, hosts)); },
    revert: () => { if (ready && !busy) void run(() => revertMatrix(settings!, profile!, site, hosts)); },
  };
}

function Cell({ row, col, st }: { row: MatrixRow; col: Column; st: MatrixState }) {
  const cell = col === 'global' ? row.global : row.local;
  const v = cellView(cell);
  const t = cellText(cell);
  return (
    <td>
      <button
        type="button" class="mx" data-col={col} data-action={v.action ?? 'none'} data-inherited={v.inherited ? 'true' : 'false'}
        title={t.title} aria-label={`${col === 'global' ? 'All sites' : 'This site'}, ${rowLabel(row)}: ${v.action ?? 'no rule'}${v.inherited ? ' (inherited)' : ''}`}
        disabled={st.busy} onClick={() => st.click(row, col)}
      >{t.short}</button>
    </td>
  );
}

/** "Dynamic rules": global and local columns, rows of the request types and of the page's hosts grouped by domain; a click cycles the action, the padlock commits. */
export function MatrixCard({ site, st }: { site: string; st: MatrixState }) {
  if (!st.m) return st.failed ? <div class="note" data-testid="matrix-failed">The rules could not be loaded.</div> : null;
  const { types, hosts } = splitRows(st.m.rows);
  const byHost = new Map(hosts.map((r) => [r.host, r]));
  const groups = groupHosts(hosts.map((r) => r.host), registrableDomain);
  return (
    <details class="cont" data-testid="matrix">
      <summary>Dynamic rules{st.m.dirty ? ' (uncommitted)' : ''}</summary>
      <div class="mxbar">
        <button type="button" class="lnk" data-testid="matrix-lock" disabled={st.busy || !st.m.dirty} aria-label="Make these rules permanent" onClick={st.commit}>Commit</button>
        <button type="button" class="lnk" data-testid="matrix-revert" disabled={st.busy || !st.m.dirty} onClick={st.revert}>Revert</button>
      </div>
      <table class="hosts mxt">
        <thead><tr><th scope="col" class="hn">Block / allow / noop</th><th scope="col">All sites</th><th scope="col">{site}</th></tr></thead>
        <tbody>
          {types.map((r) => <tr key={r.type} data-row={r.type}><th scope="row" class="hn">{rowLabel(r)}</th><Cell row={r} col="global" st={st} /><Cell row={r} col="local" st={st} /></tr>)}
          {groups.map((g) => g.hosts.map((h) => {
            const r = byHost.get(h)!;
            return <tr key={h} data-host={h}><th scope="row" class="hn">{h}</th><Cell row={r} col="global" st={st} /><Cell row={r} col="local" st={st} /></tr>;
          }))}
        </tbody>
      </table>
      {st.failed && <div class="note" data-testid="matrix-error">Could not change the rules. Try again.</div>}
    </details>
  );
}
