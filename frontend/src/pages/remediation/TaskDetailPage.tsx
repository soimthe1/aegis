import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Card, Field, Kv, PageHead, Progress, Q, errorText, useToast } from "../../components/ui";
import type { Key } from "../../i18n";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { date, dateTime, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import {
  Crumb, Due, History, Notes, Owner, OwnerSelect, Prio, PRIORITIES, TASK_STATUSES, TaskStatus, useInvalidateRem, usePeople,
  type Campaign, type HistoryItem, type Note, type Task,
} from "./shared";
import "./remediation.css";

type Detail = Task & { notes: Note[]; history: HistoryItem[] };

export default function TaskDetailPage() {
  const t = useT();
  const { id } = useParams();
  const { can } = useAuth();
  const people = usePeople();
  const q = useQuery({ queryKey: ["rem-task", id], queryFn: () => api.get<Detail>(`/remediation/tasks/${id}`) });
  const manage = can("remediation.manage");
  return (
    <Q q={q} rows={8}>{(x) => (
      <>
        <PageHead crumb={<Crumb to="/remediation?tab=tasks" label={t("rem.title")} />} title={x.title}
          subtitle={<span className="row" style={{ gap: 8 }}><TaskStatus status={x.status} overdue={x.overdue} /><Prio value={x.priority} />
            <span>{t("rem.created_by_at", { u: x.created_by, at: dateTime(x.created_at) })}</span></span>} />
        <div className="grid cols-main-side">
          <div className="col gap-4">
            <Card title={t("rem.overview")} icon="remediation">
              <div className="grid cols-2">
                <Kv items={[
                  [t("rem.exposure_cve"), x.exposure_id ? <Link to={`/exposures/${x.exposure_id}`} className="mono">{x.cve_id}</Link> : t("rem.free_form")],
                  [t("common.product"), x.product ? `${x.product} ${x.version || ""}` : null],
                  [t("rem.exposure_status"), x.exposure_status ? t(`common.state_${x.exposure_status}` as Key) : null],
                  [t("rem.campaign"), x.campaign_id ? <Link to={`/remediation/campaigns/${x.campaign_id}`}>{x.campaign}</Link> : null],
                  [t("rem.asset_scope"), x.asset_scope === "all affected" ? t("rem.scope_all_short") : x.asset_scope],
                ]} />
                <Kv items={[
                  [t("common.owner"), <Owner user={x.owner} people={people.data} />],
                  [t("rem.due_date"), x.due_date ? <Due value={x.due_date} overdue={x.overdue} /> : null],
                  [t("rem.recommended_fix"), x.recommended_fix],
                  [t("rem.completed_at"), x.completed_at ? dateTime(x.completed_at) : null],
                ]} />
              </div>
            </Card>
            <Card title={t("common.progress")} icon="target">
              <div className="row" style={{ gap: 12 }}>
                <b style={{ fontSize: 26 }}>{x.progress.toFixed(0)}%</b>
                <div className="grow"><Progress value={x.progress} tone={x.progress >= 100 ? "green" : undefined} /></div>
                <span className={`pill sm ${x.progress_mode === "manual" ? "purple" : "info"}`}>{t(`rem.pm.${x.progress_mode}` as Key)}</span>
              </div>
              <div className="callout info small mt-3">{progressExplain(t, x)}</div>
            </Card>
            {manage && <EditTask x={x} onSaved={() => q.refetch()} />}
          </div>
          <div className="col gap-4">
            <Card title={t("common.notes")} icon="edit">
              <Notes notes={x.notes} path={`/remediation/tasks/${x.id}/notes`} canAdd={manage} onAdded={() => q.refetch()} />
            </Card>
            <Card title={t("rem.history")} icon="clock"><History items={x.history} /></Card>
          </div>
        </div>
      </>
    )}</Q>
  );
}

function progressExplain(t: ReturnType<typeof useT>, x: Task): string {
  if (x.status === "completed") return t("rem.pe.completed");
  if (x.progress_mode === "manual") return t("rem.pe.manual");
  if (!x.exposure_id) return t("rem.pe.free");
  if (x.exposure_status === "resolved") return t("rem.pe.resolved");
  if (x.baseline_assets) return t("rem.pe.assets", { now: num(x.assets), base: num(x.baseline_assets) });
  return t("rem.pe.none");
}

function EditTask({ x, onSaved }: { x: Task; onSaved: () => void }) {
  const t = useT();
  const toast = useToast();
  const people = usePeople();
  const inval = useInvalidateRem();
  const camps = useQuery({ queryKey: ["rem-campaigns", ""], queryFn: () => api.get<Campaign[]>("/remediation/campaigns") });
  const [f, setF] = useState({ title: x.title, status: x.status, owner: x.owner || "", priority: x.priority || "", due_date: x.due_date || "",
    recommended_fix: x.recommended_fix || "", campaign_id: x.campaign_id ? String(x.campaign_id) : "",
    manual: x.progress_mode === "manual", manual_progress: String(x.progress_mode === "manual" ? x.progress : 0) });
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const m = useMutation({
    mutationFn: () => api.patch(`/remediation/tasks/${x.id}`, { title: f.title.trim(), status: f.status, owner: f.owner || null,
      priority: f.priority || null, due_date: f.due_date || null, recommended_fix: f.recommended_fix.trim() || null,
      campaign_id: f.campaign_id ? Number(f.campaign_id) : null, manual_progress: f.manual ? Number(f.manual_progress) : null }),
    onSuccess: () => { toast(t("common.saved")); inval(); onSaved(); }, onError: (e) => toast(errorText(e), "error"),
  });
  const mp = Number(f.manual_progress);
  return (
    <Card title={t("rem.edit_task")} icon="edit">
      <div className="form-grid">
        <Field label={t("common.title")} full><input className="input" value={f.title} onChange={set("title")} /></Field>
        <Field label={t("common.status")}><select className="select" value={f.status} onChange={set("status")}>
          {TASK_STATUSES.map((s) => <option key={s} value={s}>{t(`rem.ts.${s}` as Key)}</option>)}</select></Field>
        <Field label={t("common.priority")}><select className="select" value={f.priority} onChange={set("priority")}>
          <option value="">—</option>{PRIORITIES.map((p) => <option key={p} value={p}>{t(`sev.${p}` as Key)}</option>)}</select></Field>
        <Field label={t("common.owner")}><OwnerSelect value={f.owner} onChange={(v) => setF({ ...f, owner: v })} people={people.data} /></Field>
        <Field label={t("rem.due_date")}><input className="input" type="date" value={f.due_date} onChange={set("due_date")} /></Field>
        <Field label={t("rem.campaign")}><select className="select" value={f.campaign_id} onChange={set("campaign_id")}>
          <option value="">{t("rem.no_campaign")}</option>{camps.data?.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></Field>
        <Field label={t("rem.recommended_fix")}><input className="input" value={f.recommended_fix} onChange={set("recommended_fix")} /></Field>
        <Field label={t("rem.progress_mode")} full hint={f.manual ? t("rem.manual_hint") : t("rem.derived_hint")}>
          <div className="row" style={{ gap: 12 }}>
            <label className="check"><input type="checkbox" checked={f.manual} onChange={(e) => setF({ ...f, manual: e.target.checked })} />{t("rem.set_manually")}</label>
            {f.manual && <><input type="range" min={0} max={100} step={5} value={mp} onChange={set("manual_progress")} style={{ maxWidth: 260 }} />
              <input className="input" type="number" min={0} max={100} value={f.manual_progress} onChange={set("manual_progress")} style={{ width: 80 }} />%</>}
          </div>
        </Field>
      </div>
      <div className="row mt-3" style={{ justifyContent: "flex-end" }}>
        <button className="btn primary" disabled={!f.title.trim() || m.isPending || (f.manual && !(mp >= 0 && mp <= 100))} onClick={() => m.mutate()}>{t("common.save")}</button>
      </div>
      <div className="tiny muted">{t("rem.since", { d: date(x.created_at) })}</div>
    </Card>
  );
}
