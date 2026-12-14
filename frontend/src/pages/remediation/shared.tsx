// Remediation types, pills and the forms shared by the list and detail pages.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Band, Field, Modal, Pill, errorText, useDebounced, useToast } from "../../components/ui";
import type { Key } from "../../i18n";
import { api, type Paged } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { date, dateTime, initials, num } from "../../lib/format";
import { useT } from "../../lib/i18n";

export const PRIORITIES = ["critical", "high", "medium", "low"] as const;
export const TASK_STATUSES = ["not_started", "planned", "in_progress", "blocked", "completed", "cancelled"] as const;
export const CAMPAIGN_STATUSES = ["planned", "active", "completed", "cancelled"] as const;
export const EXC_STATUSES = ["requested", "approved", "rejected", "revoked", "expired"] as const;
export const MAX_EXCEPTION_DAYS = 365;

export interface Task {
  id: number; title: string; status: string; priority: string | null; owner: string | null; due_date: string | null;
  recommended_fix: string | null; campaign_id: number | null; campaign: string | null; exposure_id: number | null;
  cve_id: string | null; product: string | null; version: string | null; asset_scope: string; assets: number | null;
  baseline_assets: number | null; progress: number; progress_mode: "manual" | "derived"; exposure_status: string | null;
  created_by: string; created_at: string; completed_at: string | null; overdue: boolean;
}
export interface Campaign {
  id: number; name: string; description: string | null; owner: string | null; status: string; priority: string | null;
  due_date: string | null; created_by: string; created_at: string; closed_at: string | null; tasks: number;
  tasks_done: number; overdue: number; progress: number;
}
export interface Exc {
  id: number; status: string; exposure_id: number; cve_id: string; product: string; version: string; assets: number;
  scope: string; asset_scope: number[] | null; justification: string; compensating_controls: string | null;
  requested_by: string; approver: string | null; expires_at: string; decided_by: string | null; decided_at: string | null;
  decision_note: string | null; created_at: string; days_left: number;
}
export interface People {
  users: { username: string; display_name: string; role: string }[];
  approvers: { username: string; display_name: string; title: string | null }[];
}
export interface Note { author: string; body: string; at: string }
export interface HistoryItem { at: string; actor: string; action: string; before?: Record<string, unknown> | null; after: Record<string, unknown> | null }

export const usePeople = () => useQuery({ queryKey: ["rem-people"], queryFn: () => api.get<People>("/remediation/people"),
  staleTime: 300_000 });

export function useInvalidateRem() {
  const qc = useQueryClient();
  return () => {
    for (const k of ["rem-summary", "rem-campaigns", "rem-tasks", "rem-exceptions", "rem-campaign", "rem-task", "rem-exception"])
      qc.invalidateQueries({ queryKey: [k] });
  };
}

const TASK_TONE: Record<string, string> = { not_started: "grey", planned: "grey", in_progress: "info", blocked: "bad",
  completed: "ok", cancelled: "grey" };
export function TaskStatus({ status, overdue }: { status: string; overdue?: boolean }) {
  const t = useT();
  if (overdue) return <Pill tone="bad" sm>{t("rem.overdue")}</Pill>;
  return <Pill tone={TASK_TONE[status] || "grey"} sm>{t(`rem.ts.${status}` as Key)}</Pill>;
}

const CAMP_TONE: Record<string, string> = { planned: "grey", active: "info", completed: "ok", cancelled: "grey" };
export function CampaignStatus({ status }: { status: string }) {
  const t = useT();
  return <Pill tone={CAMP_TONE[status] || "grey"} sm>{t(`rem.cs.${status}` as Key)}</Pill>;
}

/** Exception status: approved shows as Active, or Expiring when 30 days or fewer are left. */
export function ExcStatus({ e }: { e: Pick<Exc, "status" | "days_left"> }) {
  const t = useT();
  if (e.status === "approved") return e.days_left <= 30
    ? <Pill tone="warn" sm>{t("rem.es.expiring")}</Pill> : <Pill tone="ok" sm>{t("rem.es.active")}</Pill>;
  const tone: Record<string, string> = { requested: "info", rejected: "bad", revoked: "grey", expired: "soft-critical" };
  return <Pill tone={tone[e.status] || "grey"} sm>{t(`rem.es.${e.status}` as Key)}</Pill>;
}

export function DaysLeft({ e }: { e: Pick<Exc, "status" | "days_left"> }) {
  const t = useT();
  if (!["approved", "requested"].includes(e.status)) return <span className="muted">—</span>;
  const cls = e.days_left < 0 ? "rem-neg" : e.days_left <= 30 ? "rem-warn" : "";
  return <span className={`strong ${cls}`}>{e.days_left < 0 ? t("rem.days_ago", { n: -e.days_left }) : t("rem.days_n", { n: e.days_left })}</span>;
}

export function Prio({ value }: { value: string | null }) {
  return value ? <Band value={value} sm /> : <span className="muted">—</span>;
}

export function Owner({ user, people }: { user: string | null; people?: People }) {
  if (!user) return <span className="muted">—</span>;
  const name = people?.users.find((u) => u.username === user)?.display_name || user;
  return <span className="row" style={{ gap: 6 }} title={name}><span className="avatar rem-av">{initials(name)}</span>
    <span className="ellipsis small">{name}</span></span>;
}

export function Due({ value, overdue }: { value: string | null; overdue?: boolean }) {
  return value ? <span className={overdue ? "rem-neg strong nowrap" : "nowrap"}>{date(value)}</span> : <span className="muted">—</span>;
}

export function Crumb({ to, label }: { to: string; label: ReactNode }) {
  return <Link to={to} className="crumb"><Icon name="chevron_left" className="flip-rtl" size={14} />{label}</Link>;
}

// ------------------------------------------------------------------ exposure picker
export interface ExposurePick {
  id: number; cve_id: string; vendor: string; product: string; version: string; assets: number; servers: number;
  workstations: number; risk_band: string | null; fixed_version: string | null; exception_state?: string;
}

export function ExposurePicker({ value, onChange }: { value: ExposurePick | null; onChange: (x: ExposurePick | null) => void }) {
  const t = useT();
  const [q, setQ] = useState("");
  const dq = useDebounced(q.trim(), 300);
  const res = useQuery({ queryKey: ["rem-expo-pick", dq], enabled: dq.length >= 2 && !value,
    queryFn: () => api.get<Paged<ExposurePick>>("/exposures", { q: dq, page_size: 8, sort: "-risk" }) });
  if (value) return (
    <div className="rem-pick-sel">
      <div className="grow">
        <div className="row" style={{ gap: 6 }}><b className="mono">{value.cve_id}</b><Band value={value.risk_band} sm /></div>
        <div className="small muted">{value.vendor} {value.product} {value.version}</div>
      </div>
      <button type="button" className="btn ghost sm" onClick={() => onChange(null)}>{t("rem.change")}</button>
    </div>
  );
  return (
    <div className="rem-pick">
      <input className="input" value={q} placeholder={t("rem.pick_placeholder")} onChange={(e) => setQ(e.target.value)} />
      {dq.length >= 2 && (
        <div className="rem-pick-list">
          {res.isLoading && <div className="small muted" style={{ padding: 8 }}>{t("app.searching")}</div>}
          {res.data?.items.length === 0 && <div className="small muted" style={{ padding: 8 }}>{t("app.no_results")}</div>}
          {res.data?.items.map((x) => (
            <button type="button" key={x.id} onClick={() => { onChange(x); setQ(""); }}>
              <span className="grow"><b className="mono">{x.cve_id}</b> <span className="small muted">{x.vendor} {x.product} {x.version}</span></span>
              <span className="small muted nowrap">{num(x.assets)} {t("common.assets").toLowerCase()}</span>
              <Band value={x.risk_band} sm />
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/** Scope summary row shown once an exposure is picked: product, asset scope, fixed version. */
export function ScopeSummary({ x }: { x: ExposurePick }) {
  const t = useT();
  return (
    <div className="rem-scope">
      <div><span>{t("rem.affected_product")}</span><b>{x.vendor} {x.product} {x.version}</b></div>
      <div><span>{t("rem.asset_scope")}</span><b>{t("rem.scope_all", { n: num(x.assets) })}</b>
        <span className="tiny muted">{num(x.servers)} {t("common.servers").toLowerCase()} · {num(x.workstations)} {t("common.workstations").toLowerCase()}</span></div>
      <div><span>{t("common.fixed_version")}</span><b>{x.fixed_version || <span className="muted small">{t("common.no_fix")}</span>}</b></div>
    </div>
  );
}

// ------------------------------------------------------------------ exception request
const isoDay = (offset: number) => { const d = new Date(); d.setDate(d.getDate() + offset); return d.toISOString().slice(0, 10); };

export function ExceptionRequestForm({ initial, onDone, onCancel }: { initial?: ExposurePick | null; onDone?: (id: number) => void; onCancel?: () => void }) {
  const t = useT();
  const toast = useToast();
  const { me } = useAuth();
  const people = usePeople();
  const inval = useInvalidateRem();
  const [x, setX] = useState<ExposurePick | null>(initial ?? null);
  const [just, setJust] = useState("");
  const [ctrl, setCtrl] = useState("");
  const [exp, setExp] = useState(isoDay(90));
  const [approver, setApprover] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const m = useMutation({
    mutationFn: () => api.post<{ id: number }>("/remediation/exceptions", { exposure_id: x!.id, justification: just.trim(),
      compensating_controls: ctrl.trim() || null, expires_at: exp, approver: approver || null }),
    onSuccess: (r) => { toast(t("rem.exc_submitted", { id: r.id })); inval(); setX(null); setJust(""); setCtrl(""); setErr(null); onDone?.(r.id); },
    onError: (e) => setErr(errorText(e)),
  });
  const approvers = (people.data?.approvers || []).filter((a) => a.username !== me.username);
  const valid = x && just.trim().length >= 5 && exp > isoDay(0) && exp <= isoDay(MAX_EXCEPTION_DAYS);
  return (
    <form className="col" style={{ gap: 10 }} onSubmit={(e) => { e.preventDefault(); if (valid) m.mutate(); }}>
      <Field label={t("rem.exposure_cve")}><ExposurePicker value={x} onChange={setX} /></Field>
      {x && <ScopeSummary x={x} />}
      <Field label={t("rem.justification")}><textarea className="textarea" rows={3} value={just} onChange={(e) => setJust(e.target.value)}
        placeholder={t("rem.justification_ph")} /></Field>
      <Field label={t("rem.controls")}><textarea className="textarea" rows={2} value={ctrl} onChange={(e) => setCtrl(e.target.value)}
        placeholder={t("rem.controls_ph")} /></Field>
      <div className="form-grid">
        <Field label={t("rem.expiry")} hint={t("rem.expiry_hint", { n: MAX_EXCEPTION_DAYS })}>
          <input className="input" type="date" value={exp} min={isoDay(1)} max={isoDay(MAX_EXCEPTION_DAYS)} onChange={(e) => setExp(e.target.value)} /></Field>
        <Field label={t("rem.approver")} hint={t("rem.approver_hint")}>
          <select className="select" value={approver} onChange={(e) => setApprover(e.target.value)}>
            <option value="">{t("rem.any_approver")}</option>
            {approvers.map((a) => <option key={a.username} value={a.username}>{a.display_name}{a.title ? ` (${a.title})` : ""}</option>)}
          </select></Field>
      </div>
      {err && <div className="callout danger small">{err}</div>}
      <div className="row" style={{ justifyContent: "flex-end" }}>
        {onCancel && <button type="button" className="btn" onClick={onCancel}>{t("common.cancel")}</button>}
        <button type="submit" className="btn primary" disabled={!valid || m.isPending}>{t("rem.submit_exception")}</button>
      </div>
    </form>
  );
}

// ------------------------------------------------------------------ campaign modal
export function CampaignModal({ initial, onClose }: { initial?: Campaign; onClose: () => void }) {
  const t = useT();
  const toast = useToast();
  const people = usePeople();
  const inval = useInvalidateRem();
  const [f, setF] = useState({ name: initial?.name || "", description: initial?.description || "", owner: initial?.owner || "",
    priority: initial?.priority || "high", status: initial?.status || "planned", due_date: initial?.due_date || "" });
  const [err, setErr] = useState<string | null>(null);
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const m = useMutation({
    mutationFn: () => {
      const body = { ...f, name: f.name.trim(), owner: f.owner || null, due_date: f.due_date || null, description: f.description.trim() || null };
      return initial ? api.patch<Campaign>(`/remediation/campaigns/${initial.id}`, body) : api.post<Campaign>("/remediation/campaigns", body);
    },
    onSuccess: () => { toast(t("common.saved")); inval(); onClose(); },
    onError: (e) => setErr(errorText(e)),
  });
  return (
    <Modal title={initial ? t("rem.edit_campaign") : t("rem.new_campaign")} icon="remediation" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={!f.name.trim() || m.isPending} onClick={() => m.mutate()}>{initial ? t("common.save") : t("common.create")}</button>
    </>}>
      <div className="form-grid">
        <Field label={t("common.name")} full><input className="input" value={f.name} onChange={set("name")} autoFocus /></Field>
        <Field label={t("common.description")} full><textarea className="textarea" value={f.description} onChange={set("description")} /></Field>
        <Field label={t("common.owner")}><OwnerSelect value={f.owner} onChange={(v) => setF({ ...f, owner: v })} people={people.data} /></Field>
        <Field label={t("common.priority")}><select className="select" value={f.priority} onChange={set("priority")}>
          {PRIORITIES.map((p) => <option key={p} value={p}>{t(`sev.${p}` as Key)}</option>)}</select></Field>
        <Field label={t("common.status")}><select className="select" value={f.status} onChange={set("status")}>
          {CAMPAIGN_STATUSES.map((s) => <option key={s} value={s}>{t(`rem.cs.${s}` as Key)}</option>)}</select></Field>
        <Field label={t("rem.due_date")}><input className="input" type="date" value={f.due_date} onChange={set("due_date")} /></Field>
      </div>
      {err && <div className="callout danger small mt-3">{err}</div>}
    </Modal>
  );
}

export function OwnerSelect({ value, onChange, people, any }: { value: string; onChange: (v: string) => void; people?: People; any?: string }) {
  const t = useT();
  return (
    <select className="select" value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">{any ?? t("rem.unassigned")}</option>
      {people?.users.map((u) => <option key={u.username} value={u.username}>{u.display_name}</option>)}
    </select>
  );
}

// ------------------------------------------------------------------ task modal
export function TaskModal({ onClose, campaignId, initialExposure }: { onClose: () => void; campaignId?: number; initialExposure?: ExposurePick | null }) {
  const t = useT();
  const toast = useToast();
  const people = usePeople();
  const inval = useInvalidateRem();
  const camps = useQuery({ queryKey: ["rem-campaigns", ""], queryFn: () => api.get<Campaign[]>("/remediation/campaigns") });
  const [mode, setMode] = useState<"exposure" | "free">("exposure");
  const [x, setX] = useState<ExposurePick | null>(initialExposure ?? null);
  const [f, setF] = useState({ title: "", campaign_id: campaignId ? String(campaignId) : "", owner: "", priority: "high",
    due_date: "", recommended_fix: "" });
  const [err, setErr] = useState<string | null>(null);
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const m = useMutation({
    mutationFn: () => api.post<{ id: number }>("/remediation/tasks", {
      ...(mode === "exposure" ? { exposure_id: x?.id } : {}),
      ...(f.title.trim() ? { title: f.title.trim() } : {}),
      ...(f.recommended_fix.trim() ? { recommended_fix: f.recommended_fix.trim() } : {}),
      campaign_id: f.campaign_id ? Number(f.campaign_id) : null, owner: f.owner || null, priority: f.priority,
      due_date: f.due_date || null, status: "not_started" }),
    onSuccess: (r) => { toast(t("rem.task_created", { id: r.id })); inval(); onClose(); },
    onError: (e) => setErr(errorText(e)),
  });
  const valid = mode === "exposure" ? !!x : !!f.title.trim() && !!f.campaign_id;
  return (
    <Modal title={t("rem.new_task")} icon="remediation" onClose={onClose} wide footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={!valid || m.isPending} onClick={() => m.mutate()}>{t("common.create")}</button>
    </>}>
      <div className="chips" style={{ marginBottom: 12 }}>
        <button type="button" className={`chip ${mode === "exposure" ? "on" : ""}`} onClick={() => setMode("exposure")}>{t("rem.from_exposure")}</button>
        <button type="button" className={`chip ${mode === "free" ? "on" : ""}`} onClick={() => setMode("free")}>{t("rem.free_form")}</button>
      </div>
      <div className="form-grid">
        {mode === "exposure" ? <>
          <Field label={t("rem.exposure_cve")} full><ExposurePicker value={x} onChange={setX} /></Field>
          {x && <div className="full"><ScopeSummary x={x} /></div>}
          <Field label={t("rem.title_optional")} full hint={t("rem.title_auto")}><input className="input" value={f.title} onChange={set("title")} /></Field>
        </> : <>
          <Field label={t("common.title")} full><input className="input" value={f.title} onChange={set("title")} /></Field>
          <div className="full small muted">{t("rem.free_form_hint")}</div>
        </>}
        <Field label={t("rem.campaign")} hint={mode === "free" ? t("rem.campaign_required") : undefined}>
          <select className="select" value={f.campaign_id} onChange={set("campaign_id")}>
            <option value="">{mode === "free" ? "—" : t("rem.no_campaign")}</option>
            {camps.data?.filter((c) => c.status !== "cancelled" && c.status !== "completed").map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select></Field>
        <Field label={t("common.owner")}><OwnerSelect value={f.owner} onChange={(v) => setF({ ...f, owner: v })} people={people.data} /></Field>
        <Field label={t("common.priority")}><select className="select" value={f.priority} onChange={set("priority")}>
          {PRIORITIES.map((p) => <option key={p} value={p}>{t(`sev.${p}` as Key)}</option>)}</select></Field>
        <Field label={t("rem.due_date")}><input className="input" type="date" value={f.due_date} onChange={set("due_date")} /></Field>
        <Field label={t("rem.recommended_fix")} full hint={mode === "exposure" ? t("rem.fix_auto") : undefined}>
          <input className="input" value={f.recommended_fix} onChange={set("recommended_fix")} /></Field>
      </div>
      {err && <div className="callout danger small mt-3">{err}</div>}
    </Modal>
  );
}

// ------------------------------------------------------------------ notes and history
export function Notes({ notes, path, canAdd, onAdded }: { notes: Note[]; path: string; canAdd: boolean; onAdded: () => void }) {
  const t = useT();
  const toast = useToast();
  const [body, setBody] = useState("");
  const m = useMutation({ mutationFn: () => api.post(path, { body: body.trim() }),
    onSuccess: () => { setBody(""); onAdded(); }, onError: (e) => toast(errorText(e), "error") });
  return (
    <div className="col">
      {canAdd && (
        <div className="col" style={{ gap: 6 }}>
          <textarea className="textarea" rows={2} value={body} placeholder={t("rem.note_ph")} onChange={(e) => setBody(e.target.value)} />
          <div><button className="btn sm primary" disabled={!body.trim() || m.isPending} onClick={() => m.mutate()}>{t("rem.add_note")}</button></div>
        </div>
      )}
      {notes.length === 0 && <div className="small muted">{t("rem.no_notes")}</div>}
      {notes.map((n, i) => (
        <div key={i} className="list-row" style={{ alignItems: "flex-start" }}>
          <span className="avatar rem-av">{initials(n.author)}</span>
          <div className="grow"><div className="small"><b>{n.author}</b> <span className="muted">· {dateTime(n.at)}</span></div>
            <div style={{ whiteSpace: "pre-wrap" }}>{n.body}</div></div>
        </div>
      ))}
    </div>
  );
}

function fmtVal(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

export function History({ items }: { items: HistoryItem[] }) {
  const t = useT();
  if (!items.length) return <div className="small muted">{t("rem.no_history")}</div>;
  return (
    <div className="timeline">
      {items.map((h, i) => {
        const after = h.after || {};
        const before = h.before || {};
        const changed = h.before ? Object.keys(after).filter((k) => fmtVal(after[k]) !== fmtVal(before[k])) : [];
        return (
          <div key={i} className={`ev ${h.action.endsWith("created") ? "low" : ""}`}>
            <div className="small"><b>{h.action}</b> <span className="muted">· {h.actor} · {dateTime(h.at)}</span></div>
            {changed.length > 0 && <div className="tiny muted">{changed.map((k) => <div key={k}><span className="mono">{k}</span>: {fmtVal(before[k])} → <b>{fmtVal(after[k])}</b></div>)}</div>}
          </div>
        );
      })}
    </div>
  );
}

export function DecisionNote({ e, approve }: { e: Exc; approve: boolean }) {
  const t = useT();
  return <div className="col small">
    <div><b className="mono">{e.cve_id}</b> · {e.product} {e.version} · {e.asset_scope ? t("rem.n_assets", { n: e.asset_scope.length }) : t("rem.scope_all", { n: num(e.assets) })}</div>
    <div>{t("rem.until", { d: date(e.expires_at) })} · {t("rem.requested_by")}: <b>{e.requested_by}</b></div>
    <div className="muted">{approve ? t("rem.approve_hint") : t("rem.reject_hint")}</div>
  </div>;
}
