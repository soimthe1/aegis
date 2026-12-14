import { useMutation, useQuery } from "@tanstack/react-query";
import { Fragment, useEffect, useState } from "react";
import { Icon } from "../../components/Icon";
import { Card, DataTable, Pager, Q, errorText, useDebounced, useToast } from "../../components/ui";
import { api, href, type Paged } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { dateTime, duration, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { JsonView, St, useInval } from "./common";

interface Job { id: number; kind: string; status: string; attempts: number; max_attempts: number; created_at: string; started_at: string | null;
  finished_at: string | null; run_after: string | null; last_error: string; progress: Record<string, unknown> | null; result: unknown;
  created_by: string | null; payload: unknown }
const JOB_STATUSES = ["queued", "running", "succeeded", "failed", "cancelled"];

export function JobsCard() {
  const t = useT();
  const toast = useToast();
  const inval = useInval();
  const { can } = useAuth();
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<number | null>(null);
  useEffect(() => setPage(1), [status]);
  const q = useQuery({ queryKey: ["adm-jobs", status, page], placeholderData: (p) => p, refetchInterval: 10_000,
    queryFn: () => api.get<Paged<Job>>("/admin/jobs", { status, page, page_size: 10 }) });
  const act = useMutation({ mutationFn: ({ id, a }: { id: number; a: "retry" | "cancel" }) => api.post(`/admin/jobs/${id}/${a}`),
    onSuccess: () => { toast(t("common.saved")); inval("adm-jobs"); }, onError: (e) => toast(errorText(e), "error") });
  const manage = can("admin.manage");
  return (
    <Card title={t("adm.jobs.title")} subtitle={t("adm.jobs.sub")} icon="list" bodyClass="" actions={
      <select className="select" style={{ width: 150, height: 32 }} value={status} onChange={(e) => setStatus(e.target.value)} aria-label={t("common.status")}>
        <option value="">{t("adm.all_statuses")}</option>{JOB_STATUSES.map((s) => <option key={s} value={s}>{t(`adm.st.${s}` as "adm.st.queued")}</option>)}</select>}>
      {q.isError ? <Q q={q}>{() => null}</Q> : <>
        <DataTable rows={q.data?.items} loading={q.isLoading} rowKey={(r) => r.id} onRowClick={(r) => setOpen(open === r.id ? null : r.id)} selected={open}
          empty={t("adm.jobs.none")} columns={[
            { key: "id", header: "#", render: (r) => r.id },
            { key: "k", header: t("common.type"), render: (r) => <div><span className="mono small">{r.kind}</span>{open === r.id && <div className="adm-job-detail" onClick={(e) => e.stopPropagation()}>
              {r.last_error && <pre className="code" style={{ maxHeight: 160, color: "var(--critical-text)" }}>{r.last_error}</pre>}
              <div className="tiny muted">payload</div><JsonView value={r.payload} />
              {r.result !== null && r.result !== undefined && <><div className="tiny muted">result</div><JsonView value={r.result} /></>}</div>}</div> },
            { key: "s", header: t("common.status"), render: (r) => <St s={r.status} /> },
            { key: "at", header: t("adm.jobs.attempts"), num: true, render: (r) => `${r.attempts}/${r.max_attempts}` },
            { key: "c", header: t("common.created"), render: (r) => <span className="small nowrap">{dateTime(r.created_at)}</span> },
            { key: "d", header: t("adm.duration"), num: true, render: (r) => <span className="small">{r.started_at && r.finished_at
              ? duration((new Date(r.finished_at).getTime() - new Date(r.started_at).getTime()) / 1000) : "—"}</span> },
            { key: "by", header: t("adm.by"), render: (r) => <span className="small">{r.created_by || "—"}</span> },
            { key: "a", header: "", render: (r) => manage ? <span onClick={(e) => e.stopPropagation()}>
              {["failed", "cancelled"].includes(r.status) && <button className="btn sm" disabled={act.isPending} onClick={() => act.mutate({ id: r.id, a: "retry" })}><Icon name="refresh" />{t("adm.jobs.retry")}</button>}
              {r.status === "queued" && <button className="btn sm danger" disabled={act.isPending} onClick={() => act.mutate({ id: r.id, a: "cancel" })}>{t("common.cancel")}</button>}
            </span> : null },
          ]} />
        {q.data && q.data.total > 0 && <Pager page={page} pages={q.data.pages} total={q.data.total} pageSize={10} onPage={setPage} />}
      </>}
    </Card>
  );
}

interface Recon { id: number; trigger: string; status: string; started_at: string; finished_at: string | null; versions_checked: number | null;
  pairs_evaluated: number | null; created: number | null; resolved: number | null; changed: number | null; reviews_opened: number | null;
  drift: unknown[]; error: string | null }

export function ReconciliationCard() {
  const t = useT();
  const toast = useToast();
  const inval = useInval();
  const { can } = useAuth();
  const q = useQuery({ queryKey: ["adm-recon"], queryFn: () => api.get<Recon[]>("/admin/reconciliation-runs"), refetchInterval: 15_000 });
  const run = useMutation({ mutationFn: () => api.post<{ job_id: number }>("/admin/reconcile"),
    onSuccess: (r) => { toast(t("adm.recon.queued", { id: r.job_id })); inval("adm-recon", "adm-jobs"); }, onError: (e) => toast(errorText(e), "error") });
  return (
    <Card title={t("adm.recon.title")} subtitle={t("adm.recon.sub")} icon="refresh" bodyClass=""
      actions={can("admin.manage") && <button className="btn outline sm" disabled={run.isPending} onClick={() => run.mutate()}>{t("adm.recon.run")}</button>}>
      <Q q={q} rows={4}>{(list) => (
        <DataTable rows={list} rowKey={(r) => r.id} maxHeight={420} empty={t("adm.recon.none")} columns={[
          { key: "id", header: "#", render: (r) => r.id },
          { key: "tr", header: t("adm.recon.trigger"), render: (r) => <span className="small">{r.trigger}</span> },
          { key: "s", header: t("common.status"), render: (r) => <span title={r.error || ""}><St s={r.status} /></span> },
          { key: "at", header: t("adm.started"), render: (r) => <span className="small nowrap">{dateTime(r.started_at)}</span> },
          { key: "v", header: t("adm.recon.checked"), num: true, render: (r) => num(r.versions_checked) },
          { key: "p", header: t("adm.recon.pairs"), num: true, render: (r) => num(r.pairs_evaluated) },
          { key: "ch", header: t("adm.recon.changes"), render: (r) => <span className="tiny nowrap">+{num(r.created)} / −{num(r.resolved)} / ~{num(r.changed)}</span> },
          { key: "rv", header: t("adm.recon.reviews"), num: true, render: (r) => num(r.reviews_opened) },
          { key: "d", header: t("adm.recon.drift"), num: true, render: (r) => r.drift?.length ? <b style={{ color: "var(--high-text)" }}>{r.drift.length}</b> : "0" },
        ]} />
      )}</Q>
    </Card>
  );
}

// ------------------------------------------------------------------ audit
interface AuditEv { id: number; at: string; actor: string; actor_type: string; action: string; entity_type: string | null; entity_id: string | null;
  before: unknown; after: unknown; reason: string | null; ip: string | null; request_id: string | null }

export function AuditCard() {
  const t = useT();
  const [f, setF] = useState({ actor: "", action: "", entity_type: "", since: "" });
  const df = useDebounced(f, 350);
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<number | null>(null);
  useEffect(() => setPage(1), [df]);
  const since = df.since ? new Date(df.since).toISOString() : undefined;
  const q = useQuery({ queryKey: ["adm-audit", df, page], placeholderData: (p) => p,
    queryFn: () => api.get<Paged<AuditEv>>("/admin/audit", { actor: df.actor, action: df.action, entity_type: df.entity_type, since, page, page_size: 15 }) });
  return (
    <Card title={t("adm.audit.title")} subtitle={t("adm.audit.sub")} icon="eye" bodyClass=""
      actions={<a className="btn sm" href={href("/admin/audit/export", { since })}><Icon name="download" />{t("common.export_csv")}</a>}>
      <div className="adm-filters">
        <input className="input" placeholder={t("adm.audit.actor")} value={f.actor} onChange={(e) => setF({ ...f, actor: e.target.value })} />
        <input className="input" placeholder={t("adm.audit.action_ph")} value={f.action} onChange={(e) => setF({ ...f, action: e.target.value })} />
        <input className="input" placeholder={t("adm.audit.entity_ph")} value={f.entity_type} onChange={(e) => setF({ ...f, entity_type: e.target.value })} />
        <label className="row small" style={{ gap: 6 }}>{t("adm.audit.since")}<input className="input" type="datetime-local" value={f.since}
          onChange={(e) => setF({ ...f, since: e.target.value })} style={{ width: 210 }} /></label>
        {Object.values(f).some(Boolean) && <button className="btn ghost sm" onClick={() => setF({ actor: "", action: "", entity_type: "", since: "" })}>{t("common.clear_all")}</button>}
      </div>
      {q.isError ? <Q q={q}>{() => null}</Q> : <>
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>{t("adm.audit.at")}</th><th>{t("adm.audit.actor")}</th><th>{t("adm.audit.action")}</th><th>{t("adm.audit.entity")}</th>
              <th>{t("common.reason")}</th><th>{t("adm.audit.ip")}</th><th /></tr></thead>
            <tbody>
              {q.isLoading && !q.data && <tr><td colSpan={7}><div className="skeleton" style={{ height: 14 }} /></td></tr>}
              {q.data?.items.map((e) => (
                <Fragment key={e.id}>
                  <tr className={`clickable ${open === e.id ? "selected" : ""}`} onClick={() => setOpen(open === e.id ? null : e.id)}>
                    <td className="nowrap small">{dateTime(e.at)}</td>
                    <td><span className="small strong">{e.actor}</span> <span className="tiny muted">{e.actor_type}</span></td>
                    <td><span className="mono small">{e.action}</span></td>
                    <td className="small">{e.entity_type ? <span>{e.entity_type}{e.entity_id ? <span className="mono"> #{e.entity_id}</span> : ""}</span> : "—"}</td>
                    <td className="small"><span className="ellipsis" style={{ display: "block", maxWidth: 220 }} title={e.reason || ""}>{e.reason || "—"}</span></td>
                    <td className="small mono">{e.ip || "—"}</td>
                    <td><Icon name={open === e.id ? "chevron_down" : "chevron_right"} className="flip-rtl" size={14} /></td>
                  </tr>
                  {open === e.id && <tr><td colSpan={7} style={{ background: "var(--surface-2)" }}>
                    <div className="grid cols-2"><div><div className="tiny muted strong">{t("adm.audit.before")}</div><JsonView value={e.before} /></div>
                      <div><div className="tiny muted strong">{t("adm.audit.after")}</div><JsonView value={e.after} /></div></div>
                    {e.request_id && <div className="tiny muted mt-2">request_id <span className="mono">{e.request_id}</span></div>}
                  </td></tr>}
                </Fragment>
              ))}
            </tbody>
          </table>
          {q.data?.items.length === 0 && <div className="empty">{t("common.empty_filtered")}</div>}
        </div>
        {q.data && q.data.total > 0 && <Pager page={page} pages={q.data.pages} total={q.data.total} pageSize={15} onPage={setPage} />}
      </>}
    </Card>
  );
}
