import { Send } from 'lucide-react';
import { useRef, useState } from 'react';
import { useConfirm } from '../../components/ConfirmContext';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatNum } from '../../lib/format';
import { CHANNELS, TRIGGERS, complete, type Channel, type Notify } from '../../lib/settings';
import { Toggle } from './parts';

type Draft = Record<string, string | boolean>;

function ChannelForm({ c, n }: { c: Channel; n: Notify }) {
  const act = useDeviceActions(), confirm = useConfirm(), [draft, setDraft] = useState<Draft>({});
  const value = (k: string) => draft[k] ?? (typeof n[k] === 'number' ? String(n[k] || '') : (n[k] as string | boolean | undefined)) ?? '';
  const put = (body: Record<string, unknown>, done: string) => act.run(() => api.put('/api/notifications', body), done), on = Boolean(n[c.on]);
  const after = { ...n, ...Object.fromEntries(c.fields.filter((f) => f.key in draft).map((f) => [f.saved ?? f.key, f.saved ? Boolean(draft[f.key]) || Boolean(n[f.saved]) : draft[f.key]])) } as Notify, ready = complete(c, after);

  return (
    <form
      className="set-form"
      onSubmit={async (e) => {
        e.preventDefault();
        const body: Record<string, unknown> = {};
        for (const f of c.fields) {
          if (!(f.key in draft)) continue;
          const v = draft[f.key];
          if (f.saved && !v) continue;
          body[f.key] = f.type === 'number' ? Number(v) : typeof v === 'string' ? v.trim() : v;
        }
        /* What is filled in for the first time is meant to be used. */
        const first = !complete(c, n) && ready;
        if (await put({ ...body, ...(first && { [c.on]: true }) }, first ? `${c.name} is set up and on` : `${c.name} is saved`)) setDraft({});
      }}
    >
      <header className="set-title">
        <div>
          <h3>{c.name}</h3>
          <p className="secondary">{c.what}</p>
        </div>
      </header>
      <Toggle title={`Send to ${c.name}`} on={on} disabled={!on && !complete(c, n)} onChange={(v) => void put({ [c.on]: v }, `${c.name} is ${v ? 'on' : 'off'}`)}>
        {complete(c, n) ? undefined : 'Fill in the fields below first.'}
      </Toggle>
      {c.fields.map((f) =>
        f.type === 'switch' ? (
          <Toggle key={f.key} title={f.label} on={Boolean(value(f.key))} onChange={(v) => setDraft({ ...draft, [f.key]: v })}>
            {f.hint}
          </Toggle>
        ) : (
          <div key={f.key} className="policy-field">
            <label htmlFor={`n-${f.key}`}>
              {f.label}
              {f.optional && <span className="set-may">may stay empty</span>}
            </label>
            <div className="set-line">
              <input
                id={`n-${f.key}`}
                className="input"
                type={f.saved ? 'password' : f.type === 'number' ? 'number' : 'text'}
                min={f.type === 'number' ? 1 : undefined}
                max={f.type === 'number' ? 65535 : undefined}
                autoComplete="off"
                spellCheck={false}
                value={String(value(f.key))}
                placeholder={f.saved && n[f.saved] ? 'Saved. Type a new one to replace it' : f.placeholder}
                onChange={(e) => setDraft({ ...draft, [f.key]: e.target.value })}
              />
              {f.saved && Boolean(n[f.saved]) && (
                <button type="button" className="btn" onClick={async () => { if (await confirm({ title: `Remove this from ${c.name}?`, effects: [`${f.label}: it is deleted from this computer.`, ...(f.optional ? [] : [`Nothing is sent to ${c.name} until there is a new one.`])], confirmLabel: 'Remove' })) await put({ [f.key]: '', ...(!f.optional && { [c.on]: false }) }, 'Removed'); }}>
                  Remove
                </button>
              )}
            </div>
            {f.hint && <small>{f.hint}</small>}
          </div>
        ),
      )}
      <button type="submit" className="btn btn-white" disabled={!c.fields.some((f) => f.key in draft)}>
        Save {c.name}
      </button>
    </form>
  );
}

/** What is told, and where to. Left the places, right the one that is open. */
export function Notifications({ notify: n, reload }: { notify: Notify; reload: () => void }) {
  const act = useDeviceActions(), [open, setOpenNow] = useState(''), right = useRef<HTMLElement>(null), [busy, setBusy] = useState(false), [rate, setRate] = useState(String(n.rate_limit_per_min ?? 10));
  const put = (body: Record<string, unknown>, done: string) => act.run(() => api.put('/api/notifications', body), done), c = CHANNELS.find((x) => x.id === open), some = CHANNELS.some((x) => n[x.on]);
  function setOpen(id: string) {
    setOpenNow(id);
    /* on a phone the form is below the list */
    if (window.innerWidth <= 900) right.current?.scrollIntoView({ block: 'start' });
  }
  return (
    <div className="with-devices set-notify">
      <section className="panel choose" aria-label="Where to">
        <Toggle title="Send notifications" on={n.enabled} onChange={(v) => void put({ enabled: v }, v ? 'Notifications are on' : 'Nothing is sent any more')} />
        <div className="set-nav">
          <button type="button" aria-pressed={!c} onClick={() => setOpen('')}>
            <b>What is told</b>
            <small>{TRIGGERS.filter(([k]) => n[k]).length} of {TRIGGERS.length} kinds of events</small>
          </button>
          <h3>Where to</h3>
          {CHANNELS.map((x) => (
            <button key={x.id} type="button" aria-pressed={x === c} onClick={() => setOpen(x.id)}>
              <b>{x.name}</b>
              <small data-on={(n.enabled && Boolean(n[x.on])) || undefined}>{n[x.on] ? (n.enabled ? 'On' : 'On, but nothing is sent') : complete(x, n) && x.id !== 'file' ? 'Off' : x.id === 'file' ? 'Off' : 'Not set up'}</small>
            </button>
          ))}
        </div>
        <footer className="set-test">
          <button
            type="button"
            className="btn"
            disabled={!some || busy}
            title={some ? undefined : 'Switch a place on first'}
            onClick={async () => {
              setBusy(true);
              await act.run(() => api.post('/api/notifications/test'), 'The test arrived everywhere it was sent');
              setBusy(false);
              reload();
            }}
          >
            <Send size={15} aria-hidden="true" />
            {busy ? 'Sending' : 'Send a test'}
          </button>
          <p className="secondary">
            {n.sent_ok || n.sent_fail ? `${formatNum(n.sent_ok)} sent, ${formatNum(n.sent_fail)} failed since the start.` : 'Nothing was sent since the start.'}
            {n.last_status && ` Last: ${n.last_status}`}
          </p>
        </footer>
      </section>
      <section ref={right} className="panel set-panel" aria-label={c ? c.name : 'What is told'}>
        {c ? (
          <ChannelForm key={c.id} c={c} n={n} />
        ) : (
          <div className="set-form">
            <header className="set-title">
              <div>
                <h3>What is told</h3>
                <p className="secondary">Every place that is on gets the same.</p>
              </div>
            </header>
            {TRIGGERS.map(([k, t, what]) => (
              <Toggle key={k} title={t} on={Boolean(n[k])} onChange={(v) => void put({ [k]: v }, `${t}: ${v ? 'told' : 'not told'}`)}>
                {what}
              </Toggle>
            ))}
            <form
              className="set-line"
              onSubmit={(e) => {
                e.preventDefault();
                void put({ rate_limit_per_min: Number(rate) }, `At most ${rate} messages a minute`);
              }}
            >
              <label className="policy-field">
                At most so many messages a minute
                <input className="input" type="number" min={1} max={600} value={rate} onChange={(e) => setRate(e.target.value)} required />
              </label>
              <button type="submit" className="btn" disabled={Number(rate) === n.rate_limit_per_min || !(Number(rate) >= 1)}>
                Save
              </button>
            </form>
            <p className="secondary">In a storm of alerts the rest is not sent. It is in WARDEN all the same.</p>
          </div>
        )}
      </section>
    </div>
  );
}
