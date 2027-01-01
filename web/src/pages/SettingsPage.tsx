import { useEffect } from 'react';
import type { NavKey } from '../App';
import { Skeleton, StateView } from '../components/State';
import { aiReady, type AiStatus } from '../lib/ai';
import { onChanged } from '../lib/api';
import { CHANNELS, type Card, type Notify, type Settings } from '../lib/settings';
import type { AuthMe, SystemStatus } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import { Account } from './settings/Account';
import { Ai } from './settings/Ai';
import { AuditLog } from './settings/AuditLog';
import { Certificate } from './settings/Certificate';
import { Data } from './settings/Data';
import { Network } from './settings/Network';
import { Notifications } from './settings/Notifications';
import { Users, type UserRow } from './settings/Users';

/* [address, name, for administrators only] */
const TABS = [['', 'Network'], ['notifications', 'Notifications', true], ['data', 'Data'], ['ai', 'AI'], ['tls', 'Certificate'], ['account', 'My account'], ['users', 'Users', true], ['log', 'Audit log', true]] as const;
const and = (x: string[]) => x.join(', ').replace(/, (?=[^,]*$)/, ' and ');

/** `#/settings/notifications`, `/data`, `/ai`, `/tls`, `/account`, `/users`, `/log`. */
export function SettingsPage({ status, isAdmin, me, param, onNavigate, onAccountChanged }: { status: SystemStatus | null; isAdmin: boolean; me: AuthMe; param: string; onNavigate: (page: NavKey, param?: string) => void; onAccountChanged: () => void }) {
  const at = param === 'access' ? 'account' : param, tabs = TABS.filter(([, , only]) => isAdmin || !only), tab = tabs.some(([k]) => k === at) ? at : '';
  const settings = useLoad<Settings>('/api/settings', { every: 30 }), cards = useLoad<{ interfaces: Card[] }>('/api/system/ifaces', { every: tab ? 0 : 10 });
  const notify = useLoad<Notify>(isAdmin ? '/api/notifications' : '', { every: tab === 'notifications' ? 10 : 0 }), users = useLoad<{ users: UserRow[] }>(isAdmin ? '/api/users' : ''), ai = useLoad<AiStatus>('/api/ai/status', { every: 30 });
  /* the card and the days are changed at another address */
  const again = settings.reload;
  useEffect(() => onChanged((p) => p.startsWith('/api/system/') && again()), [again]);
  const s = settings.data, n = notify.data, all = [settings, cards, notify, users];
  if (!s || !cards.data || (isAdmin && (!n || !users.data))) {
    const bad = all.find((x) => x.error);
    return bad ? <StateView kind="error" title="The settings did not load" action={<button type="button" className="btn btn-white" onClick={() => all.forEach((x) => x.reload())}>Try again</button>}>{bad.error}</StateView> : <Skeleton rows={9} />;
  }
  const to = n?.enabled ? CHANNELS.filter((c) => n[c.on]).map((c) => c.name) : [], card = s.capture_iface || 'the network';
  const headline = { passive: `Listens quietly on ${card}`, mirror: `Listens on the mirror port, ${card}`, redirect: `Redirects watched devices on ${card}` }[s.capture_mode];
  const facts = [
    `Records are kept for ${s.retention_days} days`,
    isAdmin && (to.length ? `Notifications go to ${and(to)}` : 'Nobody is notified'),
    ai.data && (ai.data.has_api_key ? `${ai.data.provider} answers in the AI Analyst` : aiReady(ai.data) ? 'The AI Analyst works on this computer' : 'The AI Analyst is not set up'),
    !me.two_step && 'Your account has no two-step sign-in',
    !isAdmin && 'Only administrators can change settings',
  ].filter(Boolean);
  const rank = (c: Card) => (c.name === s.capture_iface ? 0 : c.kind === 'loopback' ? 3 : c.is_up ? 1 : 2);
  const count: Record<string, number> = { users: users.data?.users.length ?? 0, notifications: to.length };
  return (
    <div className="deck tabbed settings">
      <section className="panel exam" aria-label="Settings">
        <div className="exam-say">
          <h2>{headline}</h2>
          <p>{facts.join('. ')}.</p>
        </div>
        <nav className="seg tabs" aria-label="Parts of Settings">
          {tabs.map(([k, name]) => (
            <button key={k} type="button" aria-pressed={tab === k} onClick={() => onNavigate('settings', k)}>
              {name}
              {count[k] > 0 && <span className="count">{count[k]}</span>}
            </button>
          ))}
        </nav>
      </section>
      {tab === '' && <Network settings={s} cards={[...cards.data.interfaces].sort((a, b) => rank(a) - rank(b))} status={status} isAdmin={isAdmin} />}
      {tab === 'notifications' && n && <Notifications notify={n} reload={notify.reload} />}
      {tab === 'data' && <Data settings={s} dbBytes={status?.db_bytes ?? 0} demo={me.demo_mode} isAdmin={isAdmin} />}
      {tab === 'ai' && <Ai isAdmin={isAdmin} />}
      {tab === 'tls' && <Certificate status={status} isAdmin={isAdmin} />}
      {tab === 'account' && <Account me={me} onChanged={onAccountChanged} />}
      {tab === 'users' && users.data && <Users users={users.data.users} me={me.username ?? ''} settings={s} reload={settings.reload} />}
      {tab === 'log' && <AuditLog />}
    </div>
  );
}
