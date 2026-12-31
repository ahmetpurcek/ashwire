import { useState } from 'react';
import { Severity } from '../../components/Severity';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { useLoad } from '../../lib/useLoad';

const SAMPLE = `id: open-debug-page
name: Debug page is open to everybody
severity: HIGH
protocol: http
ports: [80, 443, 8080]
path: /debug/vars
match:
  status: 200
  contains: cmdline
recommendation: Allow /debug/vars only from the same computer, or switch it off.
`;

/** Checks somebody here wrote, for what SONAR cannot know. */
export function Checks({ isAdmin, demo, onFindings }: { isAdmin: boolean; demo: boolean; onFindings: () => void }) {
  const r = useLoad<{ probes: Array<{ id: string; name: string; severity: string; protocol: string; path: string; source_file: string }> }>('/api/sonar/probes'), act = useDeviceActions();
  const [file, setFile] = useState('own_check.yaml'), [text, setText] = useState(SAMPLE);
  const list = r.data?.probes ?? [];
  return (
    <div className="bench-dialog-body">
      <section>
        <header className="ward-head">
          <div>
            <h2>{list.length ? `${list.length} check${list.length === 1 ? '' : 's'} of your own` : 'No check of your own yet'}</h2>
            <p className="secondary">They ask every open port that SONAR knows. What they find is listed under Findings.{demo && ' In the demo network they cannot run.'}</p>
          </div>
          {isAdmin && list.length > 0 && (
            <button
              type="button"
              className="btn btn-white"
              disabled={demo}
              onClick={async () => {
                if (await act.run(() => api.post('/api/sonar/probes/run', {}), 'The checks run. Look under Findings')) onFindings();
              }}
            >
              Run them now
            </button>
          )}
        </header>
        {r.error && <p className="dv-note" role="alert">{r.error}</p>}
        {list.length > 0 && (
          <div className="tablebox">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Check</th>
                  <th>Asks for</th>
                  <th>File</th>
                </tr>
              </thead>
              <tbody>
                {list.map((p) => (
                  <tr key={p.id}>
                    <td>
                      <Severity level={p.severity} />
                    </td>
                    <td>
                      <b>{p.name}</b>
                      <small>{p.id}</small>
                    </td>
                    <td>
                      {p.protocol} {p.path}
                    </td>
                    <td>{p.source_file.split('/').pop()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {isAdmin && (
        <section>
          <h2>Add a check</h2>
          <form
            className="policy-form"
            onSubmit={(e) => {
              e.preventDefault();
              void act.run(() => api.post('/api/sonar/probes', { filename: file.trim(), content: text }), `${file.trim()} is loaded`);
            }}
          >
            <label className="policy-field">
              In YAML
              <textarea className="textarea code" rows={12} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} required />
              <small>It is checked before it is saved. Protocol is http, tcp and so on; “contains” is what the answer must have in it.</small>
            </label>
            <label className="policy-field">
              Saved as
              <input className="input" value={file} onChange={(e) => setFile(e.target.value)} pattern=".+\.ya?ml" title="A name that ends with .yaml" required spellCheck={false} />
              <small>A file with the same name is replaced.</small>
            </label>
            <button type="submit" className="btn btn-white">
              Save the check
            </button>
          </form>
        </section>
      )}
    </div>
  );
}
