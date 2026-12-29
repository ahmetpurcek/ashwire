import { useCallback, useEffect, useState } from 'react';
import { UserPlus } from 'lucide-react';
import { api } from '../lib/api';
import { formatUnixTime } from '../lib/format';
import { PASSWORD_HINT } from './AccountPanel';
import { ActionMenu } from './ActionMenu';
import { useConfirm } from './ConfirmContext';
import { useToast } from './ToastContext';

interface UserRow {
  id: number;
  username: string;
  role: 'admin' | 'analyst';
  created_at: number;
  last_login: number;
  two_step: boolean;
  sso: boolean;
}

/** Everybody who may sign in. For administrators. */
export function UsersPanel({ me, onChanged, sso }: { me: string; onChanged: () => void; sso: boolean }) {
  const { push } = useToast();
  const confirm = useConfirm();
  const [users, setUsers] = useState<UserRow[]>([]);
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<UserRow['role']>('analyst');
  const [company, setCompany] = useState(false);
  const bySso = sso && company;
  const [resetting, setResetting] = useState('');
  const [newPassword, setNewPassword] = useState('');

  const load = useCallback(() => {
    api.get<{ users: UserRow[] }>('/api/users').then((r) => setUsers(r.users || [])).catch(() => {});
  }, []);
  useEffect(load, [load]);

  async function run(call: Promise<unknown>, done: string): Promise<boolean> {
    try {
      await call;
      push(done);
      load();
      onChanged();
      return true;
    } catch (err) {
      push(err instanceof Error ? err.message : 'That did not work', 'error');
      return false;
    }
  }

  const actions = (u: UserRow) => {
    const other = u.role === 'admin' ? 'analyst' : 'admin';
    return [
      {
        label: other === 'admin' ? 'Make administrator' : 'Make analyst',
        onClick: async () => {
          if (
            await confirm({
              title: `Make ${u.username} an ${other === 'admin' ? 'administrator' : 'analyst'}?`,
              description:
                other === 'admin'
                  ? 'Administrators can block devices, change every setting and manage users. The person has to sign in again.'
                  : 'Analysts can read everything and work on alerts, but not change settings. The person has to sign in again.',
              confirmLabel: 'Change role',
            })
          )
            await run(api.patch('/api/users', { username: u.username, role: other }), 'Role changed');
        },
      },
      { label: 'Set a new password', disabled: u.sso, onClick: () => { setNewPassword(''); setResetting(u.username); } },
      {
        label: 'Switch off two-step sign-in',
        disabled: !u.two_step,
        onClick: async () => {
          if (
            await confirm({
              title: `Switch off two-step sign-in for ${u.username}?`,
              description: 'For somebody who lost the phone and the recovery codes. Until it is set up again, the password alone is enough.',
              confirmLabel: 'Switch off',
              danger: true,
            })
          )
            await run(api.patch('/api/users', { username: u.username, two_step_off: true }), 'Two-step sign-in is off');
        },
      },
      {
        label: 'Delete user',
        danger: true,
        onClick: async () => {
          if (
            await confirm({
              title: `Delete ${u.username}?`,
              description: 'The person is signed out at once and cannot sign in again. What they did stays in the audit log.',
              confirmLabel: 'Delete user',
              danger: true,
            })
          )
            await run(api.del(`/api/users?username=${encodeURIComponent(u.username)}`), 'User deleted');
        },
      },
    ];
  };

  return (
    <div className="grid-2">
      <div className="panel panel-flush">
        <div className="panel-head">
          <span className="panel-title">Users ({users.length})</span>
        </div>
        <div className="table-wrap">
          <table className="data-table data-table-sticky users-table">
            <thead>
              <tr>
                <th>User</th>
                <th>Two-step</th>
                <th>Last sign-in</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id}>
                  <td>
                    <div className="mono">{u.username}</div>
                    <span className={`pill ${u.role === 'admin' ? 'pill-amber' : 'pill-steel'}`}>{u.role}</span>
                  </td>
                  <td className="muted">{u.sso ? 'Organisation account' : u.two_step ? 'On' : 'Off'}</td>
                  <td className="mono muted settings-meta-sm">{u.last_login ? formatUnixTime(u.last_login) : 'never'}</td>
                  <td className="cell-right">
                    {u.username === me ? <span className="muted">You</span> : <ActionMenu label={`Actions for ${u.username}`} items={actions(u)} />}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {resetting ? (
        <form
          className="panel"
          onSubmit={async (e) => {
            e.preventDefault();
            if (await run(api.patch('/api/users', { username: resetting, password: newPassword }), 'Password set')) setResetting('');
          }}
        >
          <span className="panel-title">New password for {resetting}</span>
          <div className="field">
            <label className="field-label" htmlFor="reset-pass">Password</label>
            <input id="reset-pass" type="password" className="input" autoComplete="new-password" autoFocus value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required />
            <span className="muted settings-desc">{PASSWORD_HINT} The person is signed out and should change it after signing in.</span>
          </div>
          <div className="settings-btn-row">
            <button type="submit" className="btn btn-white">Set password</button>
            <button type="button" className="btn" onClick={() => setResetting('')}>Cancel</button>
          </div>
        </form>
      ) : (
        <form
          className="panel"
          onSubmit={async (e) => {
            e.preventDefault();
            if (await run(api.post('/api/users', bySso ? { username: name.trim(), role, sso: true } : { username: name.trim(), password, role }), 'User added')) {
              setName('');
              setPassword('');
            }
          }}
        >
          <span className="panel-title">Add a user</span>
          {sso && (
            <div className="field">
              <label className="field-label" htmlFor="user-kind">Signs in with</label>
              <select id="user-kind" className="select" value={company ? 'sso' : 'password'} onChange={(e) => setCompany(e.target.value === 'sso')}>
                <option value="password">A password here</option>
                <option value="sso">The organisation&apos;s account</option>
              </select>
            </div>
          )}
          <div className="field">
            <label className="field-label" htmlFor="user-name">{bySso ? 'E-mail address of the account' : 'User name'}</label>
            <input id="user-name" className="input" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} required />
          </div>
          {!bySso && <div className="field">
            <label className="field-label" htmlFor="user-pass">First password</label>
            <input id="user-pass" type="password" className="input" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            <span className="muted settings-desc">{PASSWORD_HINT}</span>
          </div>}
          <div className="field">
            <label className="field-label" htmlFor="user-role">Role</label>
            <select id="user-role" className="select" value={role} onChange={(e) => setRole(e.target.value as UserRow['role'])}>
              <option value="analyst">Analyst: reads everything, works on alerts</option>
              <option value="admin">Administrator: full control</option>
            </select>
          </div>
          <button type="submit" className="btn btn-white settings-submit-btn">
            <UserPlus size={13} /> Add user
          </button>
        </form>
      )}
    </div>
  );
}
