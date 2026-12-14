import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Band, Card, DataTable, Field, Modal, Q, errorText, useDebounced, useToast } from "../../components/ui";
import type { Key } from "../../i18n";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { dateTime, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { useInval } from "./common";

type Weights = Record<string, number>;
interface ModelV { id: number; version: number; name: string; weights: Weights; thresholds: Weights; active: boolean; notes: string | null; created_by: string; created_at: string }
interface RM { active: ModelV; versions: ModelV[]; defaults: { weights: Weights; thresholds: Weights }; inputs: Record<string, string> }
interface Preview { current_version: number; bands_after: Record<string, number>; exposures_changing_band: number;
  sample: { cve_id: string; exposure_id: number; from: string | null; to: string; score_before: number | null; score_after: number }[] }

const W_KEYS = ["cvss", "kev", "epss", "asset_context", "fix_available", "age"];

export function RiskModelCard() {
  const t = useT();
  const q = useQuery({ queryKey: ["adm-risk"], queryFn: () => api.get<RM>("/admin/risk-model") });
  return (
    <Card title={t("adm.risk.title")} subtitle={t("adm.risk.sub")} icon="target">
      <Q q={q} rows={8}>{(d) => <RiskForm key={d.active.version} d={d} />}</Q>
    </Card>
  );
}

function RiskForm({ d }: { d: RM }) {
  const t = useT();
  const toast = useToast();
  const inval = useInval();
  const { can } = useAuth();
  const [w, setW] = useState<Weights>({ ...Object.fromEntries(W_KEYS.map((k) => [k, 0])), ...d.active.weights });
  const [th, setTh] = useState<Weights>({ ...d.defaults.thresholds, ...d.active.thresholds });
  const [save, setSave] = useState(false);
  const [history, setHistory] = useState(false);
  const total = W_KEYS.reduce((a, k) => a + (w[k] || 0), 0);
  const dirty = JSON.stringify([w, th]) !== JSON.stringify([{ ...Object.fromEntries(W_KEYS.map((k) => [k, 0])), ...d.active.weights }, { ...d.defaults.thresholds, ...d.active.thresholds }]);
  const body = useDebounced(JSON.stringify({ weights: w, thresholds: th }), 500);
  const prev = useQuery({ queryKey: ["adm-risk-preview", body], enabled: dirty, retry: false,
    queryFn: () => api.post<Preview>("/admin/risk-model/preview", JSON.parse(body)) });
  const valid = total > 0 && 100 >= th.critical && th.critical > th.high && th.high > th.medium && th.medium >= 0;
  const slider = (label: string, sub: string, value: number, onChange: (v: number) => void, opts: { min?: number; max?: number; step?: number; suffix?: string; share?: number } = {}) => (
    <div className="adm-slider" key={label}>
      <div><div className="small strong">{label}</div><div className="tiny muted">{sub}</div></div>
      <input type="range" min={opts.min ?? 0} max={opts.max ?? 100} step={opts.step ?? 1} value={value} disabled={!can("admin.manage")}
        onChange={(e) => onChange(Number(e.target.value))} aria-label={label} />
      <div className="adm-sv"><b>{opts.step && opts.step < 1 ? value.toFixed(2) : value}{opts.suffix ?? ""}</b>
        {opts.share !== undefined && <span className="tiny muted">{total ? `${((100 * value) / total).toFixed(0)}%` : "—"}</span>}</div>
    </div>
  );
  return (
    <div className="col" style={{ gap: 4 }}>
      <div className="row between small"><span className="muted">{t("adm.risk.active", { v: d.active.version, by: d.active.created_by, at: dateTime(d.active.created_at) })}</span>
        <span className="row" style={{ gap: 6 }}>
          <button className="btn ghost sm" onClick={() => setHistory(true)}>{t("adm.risk.history")} ({d.versions.length})</button>
          {can("admin.manage") && <button className="btn sm" onClick={() => { setW({ ...d.defaults.weights }); setTh({ ...d.defaults.thresholds }); }}>{t("adm.risk.reset")}</button>}
        </span></div>
      <div className="adm-sl-head tiny muted"><span>{t("adm.risk.input")}</span><span>{t("adm.risk.weight")}</span><span>{t("adm.risk.value_share")}</span></div>
      {W_KEYS.map((k) => slider(t(`adm.risk.w.${k}` as Key), t(`adm.risk.w.${k}_d` as Key), w[k] || 0, (v) => setW({ ...w, [k]: v }), { share: 1 }))}
      <div className="section-title mt-2">{t("adm.risk.thresholds")}</div>
      <div className="adm-th-grid">
        {(["critical", "high", "medium"] as const).map((b) => (
          <Field key={b} label={<span className="row" style={{ gap: 6 }}><Band value={b} sm /> ≥</span>}>
            <input className="input" type="number" min={0} max={100} value={th[b]} disabled={!can("admin.manage")} onChange={(e) => setTh({ ...th, [b]: Number(e.target.value) })} /></Field>
        ))}
        <Field label={t("adm.risk.kev_floor")} hint={t("adm.risk.kev_floor_d")}>
          <input className="input" type="number" min={0} max={100} value={th.kev_floor} disabled={!can("admin.manage")} onChange={(e) => setTh({ ...th, kev_floor: Number(e.target.value) })} /></Field>
        <Field label={t("adm.risk.conditional")} hint={t("adm.risk.conditional_d")}>
          <input className="input" type="number" min={0.05} max={1} step={0.05} value={th.conditional_factor} disabled={!can("admin.manage")} onChange={(e) => setTh({ ...th, conditional_factor: Number(e.target.value) })} /></Field>
        <Field label={t("adm.risk.breadth")} hint={t("adm.risk.breadth_d")}>
          <input className="input" type="number" min={1} value={th.breadth_reference} disabled={!can("admin.manage")} onChange={(e) => setTh({ ...th, breadth_reference: Number(e.target.value) })} /></Field>
      </div>
      {!valid && <div className="callout danger small">{t("adm.risk.invalid")}</div>}
      <div className={`callout ${dirty ? (prev.isError ? "danger" : "warn") : "info"} small mt-2`}>
        <Icon name={dirty ? "lightning" : "info"} />
        <div className="grow">
          {!dirty && t("adm.risk.explain")}
          {dirty && prev.isLoading && t("adm.risk.previewing")}
          {dirty && prev.isError && errorText(prev.error)}
          {dirty && prev.data && <>
            <b>{t("adm.risk.changing", { n: num(prev.data.exposures_changing_band) })}</b>
            <div className="row wrap mt-2" style={{ gap: 6 }}>{(["critical", "high", "medium", "low"] as const).map((b) =>
              <span key={b} className="row" style={{ gap: 4 }}><Band value={b} sm /> {num(prev.data!.bands_after[b])}</span>)}</div>
            {prev.data.sample.length > 0 && <div className="tiny mt-2">{prev.data.sample.slice(0, 5).map((s) => (
              <div key={s.exposure_id}><Link to={`/exposures/${s.exposure_id}`} className="mono">{s.cve_id}</Link>: {t(`sev.${s.from || "unknown"}` as Key)} ({num(s.score_before, 0)}) → <b>{t(`sev.${s.to}` as Key)}</b> ({num(s.score_after, 0)})</div>))}</div>}
          </>}
        </div>
        {can("admin.manage") && dirty && <button className="btn primary sm" disabled={!valid} onClick={() => setSave(true)}>{t("adm.risk.save")}</button>}
      </div>
      {save && <SaveModal w={w} th={th} name={d.active.name} onClose={() => setSave(false)} onSaved={(job) => { setSave(false); toast(t("adm.risk.saved", { job })); inval("adm-risk", "adm-jobs"); }} />}
      {history && <Modal title={t("adm.risk.history")} icon="clock" wide onClose={() => setHistory(false)}>
        <DataTable rows={d.versions} rowKey={(r) => r.id} columns={[
          { key: "v", header: t("common.version"), render: (r) => <b>v{r.version}{r.active && <span className="pill ok sm" style={{ marginInlineStart: 6 }}>{t("common.active")}</span>}</b> },
          { key: "w", header: t("adm.risk.weights"), render: (r) => <span className="tiny mono">{W_KEYS.map((k) => `${k}:${r.weights[k] ?? 0}`).join(" ")}</span> },
          { key: "th", header: t("adm.risk.thresholds"), render: (r) => <span className="tiny mono">C≥{r.thresholds.critical} H≥{r.thresholds.high} M≥{r.thresholds.medium} KEV≥{r.thresholds.kev_floor}</span> },
          { key: "n", header: t("common.notes"), render: (r) => <span className="small">{r.notes || "—"}</span> },
          { key: "b", header: t("adm.by"), render: (r) => <span className="small nowrap">{r.created_by} · {dateTime(r.created_at)}</span> },
        ]} />
      </Modal>}
    </div>
  );
}

function SaveModal({ w, th, name, onClose, onSaved }: { w: Weights; th: Weights; name: string; onClose: () => void; onSaved: (job: number) => void }) {
  const t = useT();
  const [notes, setNotes] = useState("");
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => setErr(null), [notes]);
  const m = useMutation({ mutationFn: () => api.post<ModelV & { recalculation_job_id: number }>("/admin/risk-model", { name, weights: w, thresholds: th, notes: notes.trim() || null }),
    onSuccess: (r) => onSaved(r.recalculation_job_id), onError: (e) => setErr(errorText(e)) });
  return (
    <Modal title={t("adm.risk.save")} icon="target" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={notes.trim().length < 5 || m.isPending} onClick={() => m.mutate()}>{t("adm.risk.save_confirm")}</button></>}>
      <div className="col">
        <div className="small">{t("adm.risk.save_hint")}</div>
        <Field label={t("adm.risk.change_reason")}><textarea className="textarea" value={notes} onChange={(e) => setNotes(e.target.value)} /></Field>
        {err && <div className="callout danger small">{err}</div>}
      </div>
    </Modal>
  );
}
