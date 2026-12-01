import { useMemo, useState } from "react";
import { Icon } from "../components/Icons";
import type { Investigation } from "../types";

interface InvestigationsPageProps {
  investigations: Investigation[];
  onNewInvestigation: () => void;
  onOpenDossier: (id: string) => void;
  onDelete: (id: string) => void;
}

export function InvestigationsPage({
  investigations,
  onNewInvestigation,
  onOpenDossier,
  onDelete,
}: InvestigationsPageProps) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return investigations.filter((v) => {
      if (statusFilter && v.status !== statusFilter) return false;
      if (!q) return true;
      const target =
        v.request?.username ||
        v.request?.email ||
        v.request?.phone ||
        v.request?.name ||
        v.request?.web ||
        v.request?.ip ||
        v.request?.query ||
        "";
      return `${target} ${v.id}`.toLowerCase().includes(q);
    });
  }, [investigations, query, statusFilter]);

  return (
    <section className="view on" id="v-investigations">
      <div className="ph2">
        <div>
          <h1>Investigations</h1>
          <p>All investigations stored according to your configured storage mode.</p>
        </div>
        <button type="button" className="btn pri" onClick={onNewInvestigation}>
          <Icon name="play" /> New investigation
        </button>
      </div>

      <div className="pan">
        <div className="fb">
          <input
            className="in"
            id="iq"
            placeholder="Filter by target or ID..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <select
            className="in"
            id="ist"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All statuses</option>
            <option value="completed">completed</option>
            <option value="partial">partial</option>
            <option value="running">running</option>
            <option value="failed">failed</option>
            <option value="cancelled">cancelled</option>
          </select>
        </div>

        <div className="tw">
          <table>
            <thead>
              <tr>
                <th>Target</th>
                <th>Type</th>
                <th>Status</th>
                <th>Findings</th>
                <th>Started</th>
                <th>ID</th>
                <th></th>
              </tr>
            </thead>
            <tbody id="ibody">
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={7} className="mut" style={{ padding: 30, textAlign: "center" }}>
                    No investigations
                  </td>
                </tr>
              ) : (
                rows.map((v) => {
                  const target =
                    v.request?.username ||
                    v.request?.email ||
                    v.request?.phone ||
                    v.request?.name ||
                    v.request?.web ||
                    v.request?.ip ||
                    v.request?.query ||
                    "—";
                  const tType =
                    v.request?.target_type ||
                    (v.request?.username
                      ? "username"
                      : v.request?.email
                      ? "email"
                      : v.request?.phone
                      ? "phone"
                      : v.request?.name
                      ? "name"
                      : v.request?.web
                      ? "web"
                      : v.request?.ip
                      ? "ip"
                      : "multi");
                  const stCls =
                    v.status === "completed"
                      ? "found"
                      : v.status === "partial"
                      ? "unknown"
                      : v.status === "failed" || v.status === "cancelled"
                      ? "error"
                      : "retry";
                  const foundN = v.findings?.filter((f) => f.status === "found").length ?? 0;

                  return (
                    <tr key={v.id} className="click" onClick={() => onOpenDossier(v.id)}>
                      <td>
                        <code>{target}</code>
                        {v.request?.case_name && <small>{v.request.case_name}</small>}
                      </td>
                      <td className="mut">{tType}</td>
                      <td>
                        <span className={`st st-${stCls}`}>{v.status}</span>
                      </td>
                      <td className="m">
                        {foundN} / {v.findings?.length ?? 0}
                      </td>
                      <td className="mut">
                        {v.created_at ? new Date(v.created_at).toLocaleString() : "—"}
                      </td>
                      <td className="m dim" style={{ fontSize: 11.5 }}>
                        {v.id.slice(0, 13)}…
                      </td>
                      <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                        <button
                          type="button"
                          className="btn sm ghost"
                          title="Delete investigation"
                          onClick={(e) => {
                            e.stopPropagation();
                            onDelete(v.id);
                          }}
                        >
                          <Icon name="trash" />
                        </button>
                        <Icon name="chev" className="dim" />
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
