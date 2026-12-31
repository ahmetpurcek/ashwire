import { UserPlus } from 'lucide-react';
import { useState } from 'react';
import { ActionMenu } from '../../components/ActionMenu';
import { useConfirm } from '../../components/ConfirmContext';
import { PasswordInput } from '../../components/PasswordInput';
import { Sheet } from '../../components/Sheet';
import { Pick } from './parts';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatUnixTime } from '../../lib/format';
import { PASSWORD_HINT, passwordRules, userNameOk } from '../../lib/password';

export interface UserRow {
  id: number;
  username: string;
  role: 'admin' | 'analyst';
  created_at: number;
  last_login: number;
  two_step: boolean;
}

const ROLES = [
  ['analyst', 'Analyst', 'Reads everything and works on alerts. Changes no settings and blocks nobody.'],
  ['admin', 'Administrator', 'May do everything: block devices, change settings, manage users.'],
] as const;

function Password({ about, onClose }: { about: string; onClose: () => void }) {
  const act = useDeviceActions(), [pass, setPass] = useState('');
  return (
    <Sheet title={`New password for ${about}`} onClose={onClose}>
      <form
        className="steps"
        onSubmit={async (e) => {
          e.preventDefault();
          if (await act.run(() => api.patch('/api/users', { username: about, password: pass }), `${about} has a new password`)) onClose();
        }}
      >
        <PasswordInput id="reset-pass" label="Password" autoComplete="new-password" autoFocus value={pass} onChange={(e) => setPass(e.target.value)} hint={`${PASSWORD_HINT} ${about} is signed out and should change it after signing in.`} required />
        <div className="dialog-footer">
          <button type="submit" className="btn btn-white" disabled={!passwordRules(about, pass).every((r) => r.ok)}>
            Set password
          </button>
        </div>
      </form>
    </Sheet>
  );
}

function Add({ onClose }: { onClose: () => void }) {
  const act = useDeviceActions(), [name, setName] = useState(''), [pass, setPass] = useState(''), [role, setRole] = useState<UserRow['role']>('analyst');
  return (
    <Sheet title="Add a user" onClose={onClose}>
      <form
        className="steps"
        onSubmit={async (e) => {
          e.preventDefault();
          if (await act.run(() => api.post('/api/users', { username: name.trim(), password: pass, role }), `${name.trim()} can sign in now`)) onClose();
        }}
      >
        <label className="policy-field">
          User name
          <input id="user-name" className="input" autoFocus autoComplete="off" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} required />
          <small>3 to 48 letters, digits, dots, dashes or underscores.</small>
        </label>
        <PasswordInput id="user-pass" label="First password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} hint={PASSWORD_HINT} required />
        <div className="set-list">
          {ROLES.map(([k, t, what]) => (
            <Pick key={k} name="role" title={t} on={role === k} onPick={() => setRole(k)}>
              {what}
            </Pick>
          ))}
        </div>
        <div className="dialog-footer">
          <button type="submit" className="btn btn-white" disabled={!userNameOk(name) || !passwordRules(name, pass).every((r) => r.ok)}>
            Add user
          </button>
        </div>
      </form>
    </Sheet>
  );
}

/** Everybody who may sign in. */
export function Users({ users, me }: { users: UserRow[]; me: string }) {
  const act = useDeviceActions(), confirm = useConfirm(), [add, setAdd] = useState(false), [reset, setReset] = useState('');
  const patch = (body: Record<string, unknown>, done: string) => act.run(() => api.patch('/api/users', body), done);

  const actions = (u: UserRow) => {
    const up = u.role !== 'admin';
    return [
      { label: up ? 'Make administrator' : 'Make analyst', onClick: async () => { if (await confirm({ title: `Make ${u.username} an ${up ? 'administrator' : 'analyst'}?`, effects: [up ? 'May block devices, change every setting and manage users.' : 'May read everything and work on alerts, but change no settings.', 'Has to sign in again.'], confirmLabel: 'Change role' })) await patch({ username: u.username, role: up ? 'admin' : 'analyst' }, 'Role changed'); } },
      { label: 'Set a new password', onClick: () => setReset(u.username) },
      { label: 'Switch off two-step sign-in', disabled: !u.two_step, onClick: async () => { if (await confirm({ title: `Switch off two-step sign-in for ${u.username}?`, effects: ['For somebody who lost the phone and the recovery codes.', 'Until it is set up again, the password alone is enough.'], confirmLabel: 'Switch off', danger: true })) await patch({ username: u.username, two_step_off: true }, 'Two-step sign-in is off'); } },
      { label: 'Delete user', danger: true, onClick: async () => { if (await confirm({ title: `Delete ${u.username}?`, effects: ['Is signed out at once and cannot sign in again.', 'What this user did stays in the audit log.'], confirmLabel: 'Delete user', danger: true })) await act.run(() => api.del(`/api/users?username=${encodeURIComponent(u.username)}`), 'User deleted'); } },
    ];
  };

  return (
    <section className="panel" aria-label="Users">
      <header className="tab-head">
        <p className="secondary">Everybody who may open this console.</p>
        <button type="button" className="btn btn-white" onClick={() => setAdd(true)}>
          <UserPlus size={15} aria-hidden="true" />
          Add a user
        </button>
      </header>
      <div className="bench-table">
        <table className="tbl roomy users-table">
          <thead>
            <tr>
              <th>User</th>
              <th>Role</th>
              <th>Two-step sign-in</th>
              <th>Last signed in</th>
              <th>Added</th>
              <th aria-label="Actions" />
            </tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td>
                  <b>{u.username}</b>
                  {u.username === me && <small> (you)</small>}
                </td>
                <td>{u.role === 'admin' ? 'Administrator' : 'Analyst'}</td>
                <td>{u.two_step ? 'On' : 'Off'}</td>
                <td>{u.last_login ? formatUnixTime(u.last_login) : 'never'}</td>
                <td>{u.created_at ? formatUnixTime(u.created_at) : ''}</td>
                <td className="num">{u.username !== me && <ActionMenu label={`Actions for ${u.username}`} items={actions(u)} />}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {add && <Add onClose={() => setAdd(false)} />}
      {reset && <Password about={reset} onClose={() => setReset('')} />}
    </section>
  );
}
