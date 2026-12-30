import { Component, type ReactNode } from 'react';
import { CircleOff, FlaskConical, Inbox, Lock, TriangleAlert, WifiOff } from 'lucide-react';

const ICON = { empty: Inbox, error: TriangleAlert, offline: WifiOff, denied: Lock, demo: FlaskConical, off: CircleOff };

/** What a screen says when it has nothing to show: why, and what to do next. */
export function StateView({
  kind,
  title,
  children,
  action,
}: {
  kind: keyof typeof ICON;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  const Icon = ICON[kind];
  return (
    <div className="state-view" role={kind === 'error' ? 'alert' : 'status'}>
      <Icon size={22} strokeWidth={1.6} aria-hidden="true" />
      <h2>{title}</h2>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

/** The outline of what is coming. Appears late, so a quick answer does not flicker. */
export function Skeleton({ rows = 6 }: { rows?: number }) {
  return (
    <div className="panel skeleton" role="status" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <span key={i} style={{ width: `${88 - ((i * 37) % 45)}%` }} />
      ))}
    </div>
  );
}

/** A page that breaks must not take the way to Undo with it. */
export class PageGuard extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    /* The files of this screen did not arrive: no connection, or Ashwire was updated and they are gone. */
    const missing = /dynamically imported module|module script/i.test(error.message);
    return (
      <StateView
        kind="error"
        title={missing ? 'This screen did not load' : 'This screen stopped working'}
        action={
          <button type="button" className="btn btn-white" onClick={() => (missing ? window.location.reload() : this.setState({ error: null }))}>
            {missing ? 'Reload Ashwire' : 'Try again'}
          </button>
        }
      >
        {missing ? 'The connection was interrupted, or Ashwire was updated and this tab still has the old version.' : `Monitoring and blocking go on. The other screens work. Reason: ${error.message}`}
      </StateView>
    );
  }
}
