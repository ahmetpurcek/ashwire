import { useEffect, useState } from 'react';
import { Download, Upload } from 'lucide-react';
import { api } from '../lib/api';
import { formatBytes } from '../lib/format';
import { useConfirm } from './ConfirmContext';
import { useToast } from './ToastContext';

/** Download the database, or put a downloaded one back. For administrators. */
export function BackupPanel({ dbBytes, demo }: { dbBytes: number; demo: boolean }) {
  const { push } = useToast();
  const confirm = useConfirm();
  const [pending, setPending] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.get<{ pending: boolean }>('/api/system/restore').then((r) => setPending(r.pending)).catch(() => {});
  }, []);

  async function restore(file: File) {
    if (
      !(await confirm({
        title: `Restore ${file.name}?`,
        description:
          'At the next start of Ashwire, everything in the database is replaced: users, alerts, devices, rules, blocks and reports. What was recorded since the backup is no longer shown. The current database is kept as ashwire.db.before-restore.',
        confirmLabel: 'Restore',
        danger: true,
      }))
    )
      return;
    setBusy(true);
    try {
      await api.postRaw('/api/system/restore', file);
      setPending(true);
      push('Backup accepted. Restart Ashwire to use it (re-enroll remote agents/probes if moving to a new machine)');
    } catch (err) {
      push(err instanceof Error ? err.message : 'The backup was not accepted', 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="panel">
      <span className="panel-title">Backup</span>
      <span className="muted settings-desc">
        One file (max 256 MB) with users, alerts, devices, rules and reports. Settings, TLS keys/certificates and API keys are not in it — if moving to a new machine, re-enroll remote agents and probes. Keep it safe: it holds password hashes and two-step sign-in secrets.
      </span>
      {pending && (
        <div className="callout callout-amber" role="status">
          <span>
            A backup is waiting. Restart Ashwire to use it: <code className="mono">sudo systemctl restart ashwire</code>
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() =>
              api
                .del('/api/system/restore')
                .then(() => {
                  setPending(false);
                  push('Restore cancelled');
                })
                .catch((err) => push(err.message, 'error'))
            }
          >
            Cancel restore
          </button>
        </div>
      )}
      <div className="settings-btn-row">
        <a className="btn" href="/api/system/backup">
          <Download size={13} /> Download backup{dbBytes > 0 ? ` (${formatBytes(dbBytes)})` : ''}
        </a>
        <label className="btn" aria-disabled={busy || demo} title={demo ? 'Not in demo mode' : undefined}>
          <Upload size={13} /> {busy ? 'Checking the file...' : 'Restore a backup'}
          <input
            type="file"
            accept=".db"
            hidden
            disabled={busy || demo}
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = '';
              if (f) void restore(f);
            }}
          />
        </label>
      </div>
    </div>
  );
}
