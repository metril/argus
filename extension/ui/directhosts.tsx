import { useEffect, useState } from 'preact/hooks';
import { DEFAULT_DIRECT_HOSTS, loadDirectHosts, parseDirectHost, saveDirectHosts } from '../lib/proxy';

/** Options section: hosts the browser reaches directly, without Argus. */
export function DirectHosts() {
  const [hosts, setHosts] = useState<string[] | null>(null);
  const [v, setV] = useState('');
  const [err, setErr] = useState('');
  useEffect(() => { void loadDirectHosts(browser).then(setHosts); }, []);
  const save = (h: string[]) => { setHosts(h); void saveDirectHosts(browser, h); };
  const add = (e: Event) => {
    e.preventDefault();
    const h = parseDirectHost(v);
    if (!h) { setErr('Enter a hostname like example.com or *.example.com (no URL, port or path).'); return; }
    setErr(''); setV('');
    if (hosts && !hosts.includes(h)) save([...hosts, h]);
  };
  return (
    <section class="card">
      <h2>Direct hosts</h2>
      <p class="muted" style="font-size:12px;margin:0 0 8px">These hosts connect directly, without Argus filtering. <code>*.example.com</code> covers subdomains only; add <code>example.com</code> too for the domain itself.</p>
      <div class="perms">
        {(hosts ?? []).map((h) => (
          <>
            <span key={h} class="mono">{h}</span>
            <button type="button" class="btn" aria-label={`Remove ${h}`} onClick={() => hosts && save(hosts.filter((x) => x !== h))}>Remove</button>
          </>
        ))}
      </div>
      <form onSubmit={add} style="display:flex;gap:8px;margin-top:8px">
        <input class="in" type="text" aria-label="Host" placeholder="*.example.com" value={v} onInput={(e) => { setV((e.target as HTMLInputElement).value); setErr(''); }} />
        <button type="submit" class="btn" disabled={!hosts}>Add</button>
        <button type="button" class="btn" disabled={!hosts} onClick={() => { setErr(''); save([...DEFAULT_DIRECT_HOSTS]); }}>Restore default</button>
      </form>
      {err && <div role="alert" style="color:var(--block);font-size:12px;margin-top:6px">{err}</div>}
    </section>
  );
}
