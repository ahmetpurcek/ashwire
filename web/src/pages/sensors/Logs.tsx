import { Plus } from 'lucide-react';
import { useState } from 'react';
import { ActionMenu } from '../../components/ActionMenu';
import { useConfirm } from '../../components/ConfirmContext';
import { Code } from '../../components/Copyable';
import { Sheet } from '../../components/Sheet';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatNum, formatUnixTime } from '../../lib/format';
import type { LogSource } from '../../lib/sensors';

const TOOLS = {
  suricata: { name: 'Suricata', path: '/var/log/suricata/eve.json', what: 'File eve.json', hint: 'Its alerts come in with the name, the category and the severity of the rule.' },
  zeek: { name: 'Zeek', path: '/opt/zeek/logs/current', what: 'Folder with the logs of today', hint: 'Its notices come in from notice.log. Both kinds of log are read, plain and JSON.' },
} as const;
type Tool = keyof typeof TOOLS;

/** The service has no right to read the files of others. This gives it the right for one folder. */
const allow = (path: string) => `sudo setfacl -R -m u:root:rX,d:u:root:rX ${path.replace(/\/[^/]*\.(json|log)$/, '')}`;

function AddLog({ had, onClose, reload }: { had?: LogSource; onClose: () => void; reload: () => void }) {
  const act = useDeviceActions(), [kind, setKind] = useState<Tool>(had?.kind ?? 'suricata'), [path, setPath] = useState(had?.path ?? TOOLS.suricata.path), [name, setName] = useState(had?.name ?? ''), [flows, setFlows] = useState(had?.flows ?? false), t = TOOLS[kind];
  return (
    <Sheet title={had ? `Change ${had.name}` : 'Read the log of another tool'} onClose={onClose}>
      <form
        className="steps"
        onSubmit={async (e) => {
          e.preventDefault();
          if (await act.run(() => api.post('/api/sensors/logs', { kind, path: path.trim(), name: name.trim() || t.name, flows }), had ? 'Changed' : `${t.name} reports to Ashwire from now on`)) {
            reload();
            onClose();
          }
        }}
      >
        {!had && (
          <div className="seg" role="group" aria-label="Tool">
            {(Object.keys(TOOLS) as Tool[]).map((k) => (
              <button
                key={k}
                type="button"
                aria-pressed={kind === k}
                onClick={() => {
                  if (path === t.path) setPath(TOOLS[k].path);
                  setKind(k);
                }}
              >
                {TOOLS[k].name}
              </button>
            ))}
          </div>
        )}
        <p className="secondary">{t.hint} What is in the log already is not read, only what comes from now on.</p>
        <div className="names">
          <label className="policy-field">
            {t.what}
            <input className="input" value={path} onChange={(e) => setPath(e.target.value)} disabled={Boolean(had)} spellCheck={false} required />
          </label>
          <label className="policy-field">
            Name
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder={t.name} maxLength={20} />
          </label>
        </div>
        <div className="rule-acts">
          <label className="rail-check">
            <input type="checkbox" checked={flows} onChange={(e) => setFlows(e.target.checked)} />
            <span>
              <b>Read its connections, too</b>
              <small>Only if it watches a place that Ashwire does not see. Otherwise everything is counted twice.</small>
            </span>
          </label>
        </div>
        <div className="dialog-footer">
          <button type="submit" className="btn btn-white" disabled={!path.trim()}>
            {had ? 'Save' : 'Read it'}
          </button>
        </div>
      </form>
    </Sheet>
  );
}

/** Suricata and Zeek on this computer: what they find stands next to what WARDEN finds. */
export function Logs({ logs, isAdmin, reload }: { logs: LogSource[]; isAdmin: boolean; reload: () => void }) {
  const act = useDeviceActions(), confirm = useConfirm(), [add, setAdd] = useState(false), [change, setChange] = useState<LogSource | null>(null), barred = logs.find((l) => l.status.includes('may not read'));
  return (
    <section className="panel" aria-label="Suricata and Zeek">
      <header className="tab-head">
        <p className="secondary">If Suricata or Zeek runs on this computer, Ashwire reads their logs and shows their findings in WARDEN, with the name of the tool.</p>
        {isAdmin && (
          <button type="button" className="btn btn-white" disabled={logs.length >= 8} title={logs.length >= 8 ? '8 logs is the most' : undefined} onClick={() => setAdd(true)}>
            <Plus size={15} aria-hidden="true" />
            Read a log
          </button>
        )}
      </header>
      {barred && isAdmin && (
        <div className="dv-note bench-none" role="alert">
          <p>{barred.status}. Give it the right with this line, then wait a moment:</p>
          <Code text={allow(barred.path)} what="The line" />
        </div>
      )}
      <div className="bench-table">
        <table className="tbl roomy">
          <thead>
            <tr>
              <th>Log</th>
              <th>State</th>
              <th>Entries read</th>
              <th>Alerts</th>
              <th>Connections</th>
              <th>Last finding</th>
              <th aria-label="Actions" />
            </tr>
          </thead>
          <tbody>
            {logs.map((l) => (
              <tr key={l.path}>
                <td>
                  <b>{l.name}</b>
                  <small>{l.path}</small>
                </td>
                <td>
                  <span className="state" data-s={l.ok ? 'running' : 'failed'}>
                    {l.ok ? 'Reading' : 'Cannot read'}
                  </span>
                  {l.status && <small>{l.status}</small>}
                </td>
                <td>
                  {formatNum(l.lines)}
                  {l.broken > 0 && <small>{formatNum(l.broken)} could not be understood</small>}
                </td>
                <td>
                  {formatNum(l.alerts)}
                  {l.repeats > 0 && <small>and {formatNum(l.repeats)} repeats</small>}
                </td>
                <td>{l.flows ? formatNum(l.connections) : 'Not read'}</td>
                <td>{l.last ? formatUnixTime(l.last) : 'none yet'}</td>
                <td className="num">
                  {isAdmin && (
                    <ActionMenu
                      label={`Actions for ${l.name}`}
                      items={[
                        { label: 'Change', onClick: () => setChange(l) },
                        {
                          label: 'Stop reading it',
                          danger: true,
                          onClick: async () => {
                            if (await confirm({ title: `Stop reading ${l.name}?`, effects: ['Its findings no longer come in. Those of before stay in WARDEN.', 'The log itself is not touched.'], confirmLabel: 'Stop reading' })) {
                              await act.run(() => api.del(`/api/sensors/logs?path=${encodeURIComponent(l.path)}`), `${l.name} is no longer read`);
                              reload();
                            }
                          },
                        },
                      ]}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!logs.length && <p className="lane-none">No log is read.</p>}
      </div>
      {(add || change) && (
        <AddLog
          had={change ?? undefined}
          reload={reload}
          onClose={() => {
            setAdd(false);
            setChange(null);
          }}
        />
      )}
    </section>
  );
}
