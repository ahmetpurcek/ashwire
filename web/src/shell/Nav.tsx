import { LogOut, Sparkles, X } from 'lucide-react';
import type { NavKey } from '../App';
import { BrandMark } from '../components/BrandMark';
import type { AuthMe, SystemStatus } from '../lib/types';
import { GROUPS, PAGES } from './pages';

type Light = 'on' | 'idle' | 'off';

/** Whether an engine is working, in light and in words. */
function engineLight(page: NavKey, st: SystemStatus | null): [Light, string] | null {
  if (!st) return null;
  const seeing = st.capture_mode > 0 || st.demo_mode;
  switch (page) {
    case 'warden':
    case 'siphon':
      return seeing ? ['on', 'working'] : ['off', 'not watching traffic'];
    case 'aegis':
      return st.aegis_mode === 'OFF' ? ['off', 'switched off'] : st.aegis_mode === 'SIMULATE' ? ['idle', 'only simulates'] : ['on', 'working'];
    case 'sensors': {
      const n = st.agents_online + st.probes_online + (st.netflow_running ? 1 : 0);
      return n ? ['on', `${n} connected`] : ['idle', 'none connected'];
    }
    default:
      return null;
  }
}

export function Nav({
  page,
  status,
  me,
  open,
  onClose,
  onGo,
  onAi,
  onSignOut,
}: {
  page: NavKey;
  status: SystemStatus | null;
  me: AuthMe;
  open: boolean;
  onClose: () => void;
  onGo: (page: NavKey) => void;
  onAi: () => void;
  onSignOut: () => void;
}) {
  const count: Partial<Record<NavKey, [number, string]>> = {
    warden: [status?.open_alerts ?? 0, 'open alerts'],
    aegis: [status?.aegis_pending ?? 0, 'waiting for your answer'],
  };

  function link(key: NavKey) {
    const { name, about, icon: Icon } = PAGES[key];
    const [n, of] = count[key] ?? [0, ''];
    const light = engineLight(key, status);
    return (
      <button
        key={key}
        type="button"
        className="nav-link"
        data-active={page === key}
        aria-current={page === key ? 'page' : undefined}
        title={[about, light?.[1]].filter(Boolean).join(', ')}
        onClick={() => onGo(key)}
      >
        <Icon size={17} strokeWidth={1.7} aria-hidden="true" />
        <span>{name}</span>
        {n > 0 && (
          <span className="nav-count">
            {n > 999 ? '999+' : n}
            <span className="sr-only"> {of}</span>
          </span>
        )}
        {light && (
          <span className="nav-light" data-light={light[0]}>
            <span className="sr-only">{light[1]}</span>
          </span>
        )}
      </button>
    );
  }

  return (
    <aside className="nav-sidebar glass" data-open={open}>
      <div className="nav-header">
        <button type="button" className="nav-brand" onClick={() => onGo('dashboard')} aria-label="Ashwire, to the dashboard">
          <BrandMark size={40} />
          <span className="nav-wordmark">ASHWIRE</span>
        </button>
        <button type="button" className="btn btn-ghost btn-icon mobile-only" onClick={onClose} aria-label="Close navigation">
          <X size={16} aria-hidden="true" />
        </button>
      </div>

      <nav className="nav-main" aria-label="Main">
        {GROUPS.map(([label, keys]) => (
          <div key={label} className="nav-group" role="group" aria-label={label}>
            <span className="nav-group-label" aria-hidden="true">
              {label}
            </span>
            {keys.map(link)}
          </div>
        ))}
        <div className="nav-group nav-end">
          <button type="button" className="nav-link" onClick={() => { onClose(); onAi(); }}>
            <Sparkles size={17} strokeWidth={1.7} aria-hidden="true" />
            <span>AI Analyst</span>
          </button>
          {link('settings')}
        </div>
      </nav>

      <div className="nav-user">
        <a className="nav-user-name" href="#/settings/account" title="My account">
          <span className="truncate">{me.username}</span>
          <small>{me.role === 'admin' ? 'Admin' : 'Analyst'}</small>
        </a>
        <button type="button" className="btn btn-ghost btn-sm" onClick={onSignOut}>
          <LogOut size={14} strokeWidth={1.7} aria-hidden="true" />
          Sign out
        </button>
      </div>
    </aside>
  );
}
