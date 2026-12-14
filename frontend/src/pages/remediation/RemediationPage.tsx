import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { Donut, TargetBars, VBars } from "../../components/charts";
import { Card, Confirm, DataTable, Kpi, PageHead, Pager, Progress, Q, Tabs, errorText, useToast } from "../../components/ui";
import type { Key } from "../../i18n";
import { api, type Paged } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { date, dateTime, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import {
  CampaignModal, CampaignStatus, DaysLeft, Due, ExcStatus, ExceptionRequestForm, Owner, Prio, PRIORITIES, TASK_STATUSES,
  TaskModal, TaskStatus, EXC_STATUSES, DecisionNote, usePeople, useInvalidateRem, type Campaign, type Exc, type ExposurePick, type Task,
} from "./shared";
import "./remediation.css";

interface Summary {
  tasks: { open: number; in_progress: number; overdue: number };
  exceptions: { active: number; expiring: number; pending: number };
  posture: { resolved: number; exception: number; in_progress: number; planned: number; overdue: number; untracked: number; fix_known: number };
  sla: { band: string; sla_days: number; on_time: number; resolved: number; overdue: number; open: number; percent: number | null }[];
  aging: { bucket: string; count: number }[];
  sla_days: Record<string, number>;
}

type TabKey = "campaigns" | "tasks" | "exceptions" | "approvals";
const SLA_TARGET = 90;
const BAND_COLORS: Record<string, string> = { critical: "--critical", high: "--high", medium: "--medium", low: "--low" };
const AGE_COLORS = ["--critical", "--high", "--medium", "--blue", "#A3A9B3"];

export default function RemediationPage() {
  const t = useT();
  const { can } = useAuth();
  const [sp, setSp] = useSearchParams();
  const tab = (["campaigns", "tasks", "exceptions", "approvals"].includes(sp.get("tab") || "") ? sp.get("tab") : "campaigns") as TabKey;
  const summary = useQuery({ queryKey: ["rem-summary"], queryFn: () => api.get<Summary>("/remediation/summary"), refetchInterval: 60_000 });
  const [newCampaign, setNewCampaign] = useState(false);
  const [newTask, setNewTask] = useState(false);
  const exposureId = sp.get("exposure_id");
  const preExposure = useQuery({ queryKey: ["rem-pre-exposure", exposureId], enabled: !!exposureId,
    queryFn: () => api.get<ExposurePick>(`/exposures/${exposureId}`) });
  const setTab = (k: TabKey) => setSp({ tab: k }, { replace: true });

  return (
    <>
      <PageHead title={t("rem.title")} subtitle={t("rem.subtitle")} meta={<div><div>{dateTime(new Date().toISOString())}</div>
        <div>{t("rem.meta")}</div></div>} />
      <Q q={summary} rows={4}>{(s) => (
        <>
          <div className="kpis">
            <Kpi icon="remediation" tone="critical" label={t("rem.kpi.open")} value={num(s.tasks.open)} note={t("rem.kpi.open_note")}
              to="/remediation?tab=tasks" />
            <Kpi icon="check_circle" tone="low" label={t("rem.kpi.fix_known")} value={num(s.posture.fix_known)} note={t("rem.kpi.fix_known_note")}
              to="/exposures?fix_known=true" />
            <Kpi icon="clock" tone="blue" label={t("rem.kpi.in_progress")} value={num(s.tasks.in_progress)} note={t("rem.kpi.in_progress_note")}
              to="/remediation?tab=tasks&status=in_progress" />
            <Kpi icon="flag" tone="purple" label={t("rem.kpi.exceptions")} value={num(s.exceptions.active)}
              note={t("rem.kpi.pending_note", { n: num(s.exceptions.pending) })} to="/remediation?tab=exceptions&status=approved" />
            <Kpi icon="hourglass" tone="high" label={t("rem.kpi.expiring")} value={num(s.exceptions.expiring)} note={t("rem.kpi.expiring_note")}
              to="/remediation?tab=exceptions&status=approved" />
            <Kpi icon="alert" tone="critical" label={t("rem.kpi.overdue")} value={num(s.tasks.overdue)} note={t("rem.kpi.overdue_note")}
              to="/remediation?tab=tasks&overdue=true" />
          </div>
          <div className="grid cols-3" style={{ marginBottom: 14 }}>
            <PostureCard s={s} />
            <Card title={t("rem.sla")} subtitle={t("rem.sla_sub")} icon="clock">
              <TargetBars target={SLA_TARGET} height={150} rows={s.sla.map((r) => ({ label: t(`sev.${r.band}` as Key), value: r.percent,
                color: BAND_COLORS[r.band] }))} />
              <div className="rem-sla-days">
                {s.sla.map((r) => (
                  <div key={r.band} title={t("rem.sla_counts", { on: num(r.on_time), resolved: num(r.resolved), overdue: num(r.overdue) })}>
                    <span className="row" style={{ gap: 5 }}><i className={`dot ${r.band}`} /><b>{t(`sev.${r.band}` as Key)}</b></span>
                    <span className="muted">{t("rem.sla_d", { n: r.sla_days })} · {r.percent === null ? t("rem.sla_na") : t("rem.sla_on_time", { on: num(r.on_time), n: num(r.resolved + r.overdue) })}</span>
                  </div>
                ))}
              </div>
              <div className="tiny muted mt-2">{t("rem.sla_note", { n: SLA_TARGET })}</div>
            </Card>
            <Card title={t("rem.aging")} subtitle={t("rem.aging_sub")} icon="reports">
              <VBars height={210} data={s.aging.map((a, i) => ({ label: a.bucket, value: a.count, color: AGE_COLORS[i] }))} />
              <div className="small muted center">{t("rem.age_days")}</div>
            </Card>
          </div>
        </>
      )}</Q>

      <div className="grid cols-main-side rem-main">
        <Card bodyClass="">
          <Tabs value={tab} onChange={setTab} tabs={[
            { key: "campaigns", label: t("rem.tab.campaigns"), icon: "flag" },
            { key: "tasks", label: t("rem.tab.tasks"), icon: "list", count: summary.data?.tasks.open },
            { key: "exceptions", label: t("rem.tab.exceptions"), icon: "shield" },
            { key: "approvals", label: t("rem.tab.approvals"), icon: "users", count: summary.data?.exceptions.pending },
          ]} />
          {tab === "campaigns" && <CampaignsTab onNew={can("remediation.manage") ? () => setNewCampaign(true) : undefined} />}
          {tab === "tasks" && <TasksTab onNew={can("remediation.manage") ? () => setNewTask(true) : undefined} />}
          {tab === "exceptions" && <ExceptionsTab />}
          {tab === "approvals" && <ApprovalsTab />}
        </Card>
        <div className="col gap-4">
          {can("exceptions.request") && (
            <Card title={t("rem.exc_request")} subtitle={t("rem.exc_request_sub")} icon="edit">
              {exposureId && preExposure.isLoading ? null :
                <ExceptionRequestForm key={preExposure.data?.id ?? "none"} initial={preExposure.data ?? null} />}
            </Card>
          )}
          <ActiveExceptions onAll={() => setSp({ tab: "exceptions", status: "approved" }, { replace: true })} />
        </div>
      </div>
      {newCampaign && <CampaignModal onClose={() => setNewCampaign(false)} />}
      {newTask && <TaskModal onClose={() => setNewTask(false)} />}
    </>
  );
}

function PostureCard({ s }: { s: Summary }) {
  const t = useT();
  const p = s.posture;
  const items = [
    { k: "resolved", label: t("rem.p.resolved"), value: p.resolved, color: "--low", to: "/exposures?status=resolved" },
    { k: "in_progress", label: t("rem.p.in_progress"), value: p.in_progress, color: "--blue", to: "/exposures?remediation_state=in_progress" },
    { k: "planned", label: t("rem.p.planned"), value: p.planned, color: "#8A9BB0", to: "/exposures?remediation_state=planned" },
    { k: "exception", label: t("rem.p.exception"), value: p.exception, color: "--high", to: "/exposures?exception_state=active" },
    { k: "overdue", label: t("rem.p.overdue"), value: p.overdue, color: "--critical" },
    { k: "untracked", label: t("rem.p.untracked"), value: p.untracked, color: "--purple" },
  ];
  const total = items.reduce((a, b) => a + b.value, 0);
  return (
    <Card title={t("rem.posture")} subtitle={t("rem.posture_sub")} icon="shield">
      <div className="row" style={{ alignItems: "center", gap: 14 }}>
        <div style={{ flex: "0 0 44%" }}><Donut height={196} center={num(total)} centerLabel={t("common.exposures")} data={items} /></div>
        <div className="col grow" style={{ gap: 6 }}>
          {items.map((i) => (
            <div key={i.k} className="rem-legend-row">
              <i className="dot" style={{ background: i.color.startsWith("--") ? `var(${i.color})` : i.color }} />
              <span className="grow small">{i.to ? <Link to={i.to} style={{ color: "inherit" }}>{i.label}</Link> : i.label}</span>
              <span className="small strong num">{num(i.value)}</span>
              <span className="tiny muted num" style={{ width: 48, textAlign: "end" }}>({total ? ((100 * i.value) / total).toFixed(1) : "0.0"}%)</span>
            </div>
          ))}
          <div className="tiny muted">{t("rem.posture_note")}</div>
        </div>
      </div>
    </Card>
  );
}

// ------------------------------------------------------------------ campaigns
function CampaignsTab({ onNew }: { onNew?: () => void }) {
  const t = useT();
  const nav = useNavigate();
  const people = usePeople();
  const [status, setStatus] = useState("");
  const q = useQuery({ queryKey: ["rem-campaigns", status], queryFn: () => api.get<Campaign[]>("/remediation/campaigns", { status }) });
  return (
    <>
      <div className="rem-tab-head">
        <div className="grow"><div className="card-title">{t("rem.campaigns_title")}</div><div className="card-sub">{t("rem.campaigns_sub")}</div></div>
        <select className="select" style={{ width: 160 }} value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">{t("rem.all_statuses")}</option>
          {["planned", "active", "completed", "cancelled"].map((s) => <option key={s} value={s}>{t(`rem.cs.${s}` as Key)}</option>)}
        </select>
        {onNew && <button className="btn primary" onClick={onNew}>+ {t("rem.new_campaign")}</button>}
      </div>
      {q.isError ? <Q q={q}>{() => null}</Q> : (
        <DataTable rows={q.data} loading={q.isLoading} rowKey={(r) => r.id} onRowClick={(r) => nav(`/remediation/campaigns/${r.id}`)}
          empty={t("rem.no_campaigns")} columns={[
            { key: "name", header: t("common.name"), render: (r) => <div><div className="row" style={{ gap: 6 }}><Link to={`/remediation/campaigns/${r.id}`} className="strong">{r.name}</Link><CampaignStatus status={r.status} /></div>
              {r.description && <div className="sub ellipsis" style={{ maxWidth: 230 }} title={r.description}>{r.description}</div>}</div> },
            { key: "owner", header: t("common.owner"), render: (r) => <Owner user={r.owner} people={people.data} /> },
            { key: "prio", header: t("common.priority"), render: (r) => <Prio value={r.priority} /> },
            { key: "due", header: t("rem.due_date"), render: (r) => <Due value={r.due_date} /> },
            { key: "tasks", header: t("rem.tasks_done"), num: true, render: (r) => <span className="nowrap"><b>{num(r.tasks_done)}</b> / {num(r.tasks)}
              {r.overdue > 0 && <div className="tiny rem-neg strong">{t("rem.n_overdue", { n: num(r.overdue) })}</div>}</span> },
            { key: "progress", header: t("common.progress"), width: 130, render: (r) => <div className="row"><div className="grow"><Progress value={r.progress} tone={r.progress >= 100 ? "green" : undefined} /></div>
              <span className="small num" style={{ width: 42, textAlign: "end" }}>{r.progress.toFixed(0)}%</span></div> },
          ]} />
      )}
    </>
  );
}

// ------------------------------------------------------------------ tasks
function TasksTab({ onNew }: { onNew?: () => void }) {
  const t = useT();
  const toast = useToast();
  const { can } = useAuth();
  const people = usePeople();
  const inval = useInvalidateRem();
  const [sp, setSp] = useSearchParams();
  const camps = useQuery({ queryKey: ["rem-campaigns", ""], queryFn: () => api.get<Campaign[]>("/remediation/campaigns") });
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(15);
  const f = { status: sp.get("status") || "", owner: sp.get("owner") || "", priority: sp.get("priority") || "",
    overdue: sp.get("overdue") === "true", campaign_id: sp.get("campaign_id") || "" };
  const setF = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); n.set("tab", "tasks"); setSp(n, { replace: true }); };
  useEffect(() => setPage(1), [sp]);
  const q = useQuery({ queryKey: ["rem-tasks", f, page, size], placeholderData: (p) => p,
    queryFn: () => api.get<Paged<Task>>("/remediation/tasks", { ...f, overdue: f.overdue || undefined, page, page_size: size }) });
  const upd = useMutation({ mutationFn: ({ id, status }: { id: number; status: string }) => api.patch(`/remediation/tasks/${id}`, { status }),
    onSuccess: () => { toast(t("common.saved")); inval(); }, onError: (e) => toast(errorText(e), "error") });
  const manage = can("remediation.manage");
  const active = Object.values(f).some(Boolean);
  return (
    <>
      <div className="rem-tab-head">
        <div className="grow"><div className="card-title">{t("rem.tasks_title")}</div><div className="card-sub">{t("rem.tasks_sub")}</div></div>
        {onNew && <button className="btn primary" onClick={onNew}>+ {t("rem.new_task")}</button>}
      </div>
      <div className="rem-filters">
        <select className="select" value={f.status} onChange={(e) => setF("status", e.target.value)}>
          <option value="">{t("rem.all_statuses")}</option>
          {TASK_STATUSES.map((s) => <option key={s} value={s}>{t(`rem.ts.${s}` as Key)}</option>)}</select>
        <select className="select" value={f.owner} onChange={(e) => setF("owner", e.target.value)}>
          <option value="">{t("rem.all_owners")}</option>
          {people.data?.users.map((u) => <option key={u.username} value={u.username}>{u.display_name}</option>)}</select>
        <select className="select" value={f.priority} onChange={(e) => setF("priority", e.target.value)}>
          <option value="">{t("rem.all_priorities")}</option>
          {PRIORITIES.map((p) => <option key={p} value={p}>{t(`sev.${p}` as Key)}</option>)}</select>
        <select className="select" value={f.campaign_id} onChange={(e) => setF("campaign_id", e.target.value)}>
          <option value="">{t("rem.all_campaigns")}</option>
          {camps.data?.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select>
        <label className="check nowrap"><input type="checkbox" checked={f.overdue} onChange={(e) => setF("overdue", e.target.checked ? "true" : "")} />{t("rem.overdue_only")}</label>
        {active && <button className="btn ghost sm" onClick={() => setSp({ tab: "tasks" }, { replace: true })}>{t("common.clear_all")}</button>}
      </div>
      {q.isError ? <Q q={q}>{() => null}</Q> : <>
        <DataTable rows={q.data?.items} loading={q.isLoading} rowKey={(r) => r.id} empty={t("rem.no_tasks")} columns={[
          { key: "cve", header: t("rem.exposure_cve"), render: (r) => r.exposure_id
            ? <Link to={`/exposures/${r.exposure_id}`} className="mono nowrap">{r.cve_id}</Link> : <span className="tag">{t("rem.free_form")}</span> },
          { key: "title", header: t("rem.task"), render: (r) => <div style={{ maxWidth: 260 }}>
            <Link to={`/remediation/tasks/${r.id}`} className="strong ellipsis" style={{ display: "block" }} title={r.title}>{r.product || r.title}</Link>
            <div className="sub ellipsis">{[r.version, r.assets !== null ? t("rem.n_assets", { n: num(r.assets) }) : r.campaign].filter(Boolean).join(" · ")}</div></div> },
          { key: "fix", header: t("rem.recommended_fix"), render: (r) => <span className="ellipsis small" dir="auto" style={{ display: "block", maxWidth: 170 }}
            title={r.recommended_fix || ""}>{r.recommended_fix || "—"}</span> },
          { key: "owner", header: t("common.owner"), render: (r) => <Owner user={r.owner} people={people.data} /> },
          { key: "due", header: t("rem.due_date"), render: (r) => <Due value={r.due_date} overdue={r.overdue} /> },
          { key: "status", header: t("common.status"), render: (r) => manage && !["completed", "cancelled"].includes(r.status) ? (
            <div className="row" style={{ gap: 4 }}>
              <select className={`select rem-inline ${r.overdue ? "od" : r.status}`} value={r.status} disabled={upd.isPending}
                onChange={(e) => upd.mutate({ id: r.id, status: e.target.value })} aria-label={t("common.status")}>
                {TASK_STATUSES.map((s) => <option key={s} value={s}>{t(`rem.ts.${s}` as Key)}</option>)}
              </select>
              {r.overdue && <span className="pill bad sm">!</span>}
            </div>) : <TaskStatus status={r.status} overdue={r.overdue} /> },
          { key: "progress", header: t("common.progress"), width: 130, render: (r) => <div className="row" title={t(`rem.pm.${r.progress_mode}` as Key)}>
            <div className="grow"><Progress value={r.progress} tone={r.progress >= 100 ? "green" : undefined} /></div>
            <span className="small num" style={{ width: 36, textAlign: "end" }}>{r.progress.toFixed(0)}%</span></div> },
          { key: "prio", header: t("common.priority"), render: (r) => <Prio value={r.priority} /> },
        ]} />
        {q.data && q.data.total > 0 && <Pager page={page} pages={q.data.pages} total={q.data.total} pageSize={size} onPage={setPage}
          onPageSize={(n) => { setSize(n); setPage(1); }} />}
      </>}
    </>
  );
}

// ------------------------------------------------------------------ exceptions
function excColumns(t: ReturnType<typeof useT>) {
  return [
    { key: "cve", header: t("common.cve"), render: (r: Exc) => <Link to={`/remediation/exceptions/${r.id}`} className="mono nowrap">{r.cve_id}</Link> },
    { key: "product", header: t("common.product"), render: (r: Exc) => <div title={r.justification}><div className="strong nowrap">{r.product}</div><div className="sub">{r.version}</div></div> },
    { key: "scope", header: t("rem.asset_scope"), render: (r: Exc) => <span className="small">{r.asset_scope ? t("rem.n_assets", { n: r.asset_scope.length }) : t("rem.scope_all", { n: num(r.assets) })}</span> },
    { key: "req", header: t("rem.requested_by"), render: (r: Exc) => <div className="small nowrap">{r.requested_by}
      <div className="tiny muted">→ {r.decided_by || r.approver || t("rem.any_approver")}</div></div> },
    { key: "exp", header: t("rem.expires"), render: (r: Exc) => <span className="nowrap">{date(r.expires_at)}</span> },
    { key: "left", header: t("rem.days_left"), num: true, render: (r: Exc) => <DaysLeft e={r} /> },
    { key: "status", header: t("common.status"), render: (r: Exc) => <ExcStatus e={r} /> },
  ];
}

function ExceptionsTab() {
  const t = useT();
  const nav = useNavigate();
  const [sp, setSp] = useSearchParams();
  const status = sp.get("status") || "";
  const mine = sp.get("mine") === "true";
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [status, mine]);
  const q = useQuery({ queryKey: ["rem-exceptions", status, mine, page], placeholderData: (p) => p,
    queryFn: () => api.get<Paged<Exc>>("/remediation/exceptions", { status, mine: mine || undefined, page, page_size: 15 }) });
  const setF = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); n.set("tab", "exceptions"); setSp(n, { replace: true }); };
  return (
    <>
      <div className="rem-tab-head">
        <div className="grow"><div className="card-title">{t("rem.exceptions_title")}</div><div className="card-sub">{t("rem.exceptions_sub")}</div></div>
        <label className="check nowrap"><input type="checkbox" checked={mine} onChange={(e) => setF("mine", e.target.checked ? "true" : "")} />{t("rem.mine")}</label>
        <select className="select" style={{ width: 170 }} value={status} onChange={(e) => setF("status", e.target.value)}>
          <option value="">{t("rem.all_statuses")}</option>
          {EXC_STATUSES.map((s) => <option key={s} value={s}>{t(`rem.es.${s === "approved" ? "active" : s}` as Key)}</option>)}
        </select>
      </div>
      {q.isError ? <Q q={q}>{() => null}</Q> : <>
        <DataTable rows={q.data?.items} loading={q.isLoading} rowKey={(r) => r.id} onRowClick={(r) => nav(`/remediation/exceptions/${r.id}`)}
          empty={t("rem.no_exceptions")} columns={excColumns(t)} />
        {q.data && q.data.total > 0 && <Pager page={page} pages={q.data.pages} total={q.data.total} pageSize={15} onPage={setPage} />}
      </>}
    </>
  );
}

function ApprovalsTab() {
  const t = useT();
  const toast = useToast();
  const { can, me } = useAuth();
  const inval = useInvalidateRem();
  const [page, setPage] = useState(1);
  const [decide, setDecide] = useState<{ e: Exc; approve: boolean } | null>(null);
  const q = useQuery({ queryKey: ["rem-exceptions", "requested", false, page], placeholderData: (p) => p,
    queryFn: () => api.get<Paged<Exc>>("/remediation/exceptions", { status: "requested", page, page_size: 15 }) });
  const m = useMutation({ mutationFn: ({ id, approve, note }: { id: number; approve: boolean; note: string }) =>
    api.post(`/remediation/exceptions/${id}/decision`, { approve, note: note || null }),
  onSuccess: (_r, v) => { toast(v.approve ? t("rem.approved_toast") : t("rem.rejected_toast")); setDecide(null); inval(); },
  onError: (e) => toast(errorText(e), "error") });
  const approver = can("exceptions.approve");
  const blocked = (e: Exc) => e.requested_by === me.username ? t("rem.own_request") : e.approver && e.approver !== me.username
    ? t("rem.assigned_to", { u: e.approver }) : null;
  return (
    <>
      <div className="rem-tab-head">
        <div className="grow"><div className="card-title">{t("rem.approvals_title")}</div><div className="card-sub">{t("rem.approvals_sub")}</div></div>
      </div>
      {!approver && <div className="callout info small" style={{ margin: "0 16px 10px" }}>{t("rem.approvals_readonly")}</div>}
      {q.isError ? <Q q={q}>{() => null}</Q> : <>
        <DataTable rows={q.data?.items} loading={q.isLoading} rowKey={(r) => r.id} empty={t("rem.no_approvals")} columns={[
          ...excColumns(t).filter((c) => !["status", "left"].includes(c.key)),
          { key: "act", header: t("common.actions"), render: (r: Exc) => {
            if (!approver) return <ExcStatus e={r} />;
            const why = blocked(r);
            return why ? <span className="tiny muted">{why}</span> : (
              <div className="row nowrap" style={{ gap: 4 }}>
                <button className="btn sm success" onClick={() => setDecide({ e: r, approve: true })}>{t("rem.approve")}</button>
                <button className="btn sm danger" onClick={() => setDecide({ e: r, approve: false })}>{t("rem.reject")}</button>
              </div>);
          } },
        ]} />
        {q.data && q.data.total > 0 && <Pager page={page} pages={q.data.pages} total={q.data.total} pageSize={15} onPage={setPage} />}
      </>}
      {decide && <Confirm title={decide.approve ? t("rem.approve_title") : t("rem.reject_title")} danger={!decide.approve}
        requireReason={!decide.approve} busy={m.isPending} confirmLabel={decide.approve ? t("rem.approve") : t("rem.reject")}
        message={<DecisionNote e={decide.e} approve={decide.approve} />} onClose={() => setDecide(null)}
        onConfirm={(note) => m.mutate({ id: decide.e.id, approve: decide.approve, note })} />}
    </>
  );
}

function ActiveExceptions({ onAll }: { onAll: () => void }) {
  const t = useT();
  const q = useQuery({ queryKey: ["rem-exceptions", "approved", "side"], queryFn: () => api.get<Paged<Exc>>("/remediation/exceptions", { status: "approved", page_size: 8 }) });
  return (
    <Card title={t("rem.active_exceptions")} icon="list" bodyClass="" actions={<button className="btn ghost sm" onClick={onAll}>{t("common.view_all")}</button>}>
      <Q q={q} rows={4}>{(d) => (
        <DataTable rows={d.items} rowKey={(r) => r.id} empty={t("rem.no_active_exceptions")} columns={[
          { key: "cve", header: t("common.cve"), render: (r) => <Link to={`/remediation/exceptions/${r.id}`} className="mono small nowrap">{r.cve_id}</Link> },
          { key: "p", header: t("common.product"), render: (r) => <span className="small ellipsis" style={{ display: "block", maxWidth: 110 }} title={r.product}>{r.product}</span> },
          { key: "a", header: t("common.assets"), num: true, render: (r) => <span className="small">{num(r.asset_scope ? r.asset_scope.length : r.assets)}</span> },
          { key: "e", header: t("rem.expires"), render: (r) => <span className="small nowrap">{date(r.expires_at)}</span> },
          { key: "s", header: t("common.status"), render: (r) => <ExcStatus e={r} /> },
        ]} />
      )}</Q>
    </Card>
  );
}
