// Building blocks shared by the Exposures, Vulnerabilities and Assets screens (panel, evidence, risk explanation,
// remediation / exception dialogs, URL query state).
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Icon } from "../../components/Icon";
import {
  Band, Card, DataTable, Field, Kv, Modal, Pager, Pill, Q, ScoreBubble, Tabs, errorText, useDebounced, useToast,
} from "../../components/ui";
import type { Key } from "../../i18n";
import { api, type Paged } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { ago, date, dateTime, epss, num, pct } from "../../lib/format";
import { useT } from "../../lib/i18n";
import "./exposures.css";

// ------------------------------------------------------------------ types
export interface ExposureRow {
  id: number; status: string; cve_id: string; vulnerability_id: number; title: string | null; description: string;
  vendor: string; product: string; product_id: number; version: string; software_version_id: number;
  risk_score: number | null; risk_band: string | null; severity: string | null; cvss: number | null;
  cvss_version: string | null; epss: number | null; epss_percentile: number | null; kev: boolean; assets: number;
  servers: number; workstations: number; max_criticality: string | null; match_status: string;
  confidence: number | null; fixed_version: string | null; exception_state: string; remediation_state: string;
  first_detected_at: string | null; resolved_at: string | null; resolution_reason: string | null;
}

export interface Evidence {
  observed?: { swip_software_id?: string; raw_name: string; raw_version: string | null; publisher: string | null;
    resolution_method: string | null; resolution_confidence: number | null; resolution_status: string }[];
  canonical?: { vendor: string; product: string; version: string; update: string | null; cpe: string | null };
  mapping_confidence?: number | null;
  matched?: { criteria: string; level: string; note: string; range: string; configuration_index: number;
    configuration_shape: string; platforms: string[] }[];
  vulnerability?: { cve_id: string; revision: number; revision_id: number; source_last_modified: string; vuln_status: string };
  analyst_confirmed?: unknown;
}

export interface RiskExplain {
  score: number; band: string; model_version: number; model_name: string; inputs: Record<string, unknown>;
  explanation: { input: string; label: string; weight?: number; value?: number | null; contribution?: number;
    status?: string; note: string }[];
}

export interface ExposureDetail extends ExposureRow {
  evidence: Evidence; product_cpe: string; vulnerability_revision_id: number | null; risk: RiskExplain;
  events: { event: string; at: string; cause_type: string | null; cause_ref: string | null; details: Record<string, unknown> | null }[];
  tasks: { id: number; title: string; status: string; owner: string | null; due_date: string | null; priority: string | null }[];
  exceptions: { id: number; status: string; expires_at: string; requested_by: string; scope: "all" | number }[];
  epss_date: string | null;
}

export interface ExposureAsset {
  asset_id: number; hostname: string; asset_type: string; os: string | null; business_unit: string | null;
  criticality: string | null; environment: string | null; internet_facing: boolean | null; observed_name: string;
  observed_version: string | null; install_path: string | null; last_seen: string | null; excepted: boolean;
}

/** Target of the remediation / exception dialogs. */
export interface ExposureRef {
  id: number; cve_id: string; vendor: string; product: string; version: string; fixed_version: string | null; assets: number;
}

// ------------------------------------------------------------------ helpers
/** Translate `${prefix}.${value}`; unknown values are shown as received (never invented). */
export function useLabel() {
  const t = useT();
  return (prefix: string, v: string | null | undefined): string => {
    if (v === null || v === undefined || v === "") return "—";
    const k = `${prefix}.${v}` as Key;
    const s = t(k);
    return s === k ? v.replace(/_/g, " ") : s;
  };
}

/** URL query-string state: filters, sort, page and selection live in the address bar (shareable links). */
export function useQueryState() {
  const [sp, setSp] = useSearchParams();
  const set = (patch: Record<string, string | string[] | number | boolean | null | undefined>, keepPage = false) =>
    setSp((prev) => {
      const n = new URLSearchParams(prev);
      for (const [k, v] of Object.entries(patch)) {
        n.delete(k);
        if (Array.isArray(v)) v.forEach((x) => n.append(k, x));
        else if (v !== null && v !== undefined && v !== "") n.set(k, String(v));
      }
      if (!keepPage && !("page" in patch)) n.delete("page");
      return n;
    }, { replace: true });
  const params = (exclude: string[] = []) => {
    const out: Record<string, string | string[]> = {};
    for (const k of new Set(sp.keys())) {
      if (exclude.includes(k)) continue;
      const all = sp.getAll(k);
      out[k] = all.length > 1 ? all : all[0]!;
    }
    return out;
  };
  return { sp, get: (k: string) => sp.get(k) ?? "", all: (k: string) => sp.getAll(k), set, params };
}

/** Text input that writes to the URL after a short pause, and follows external URL changes. */
export function LazyInput({ value, onChange, placeholder, type = "text", step, min, max, className = "input", icon }: {
  value: string; onChange: (v: string) => void; placeholder?: string; type?: string; step?: string; min?: string;
  max?: string; className?: string; icon?: boolean;
}) {
  const [v, setV] = useState(value);
  const d = useDebounced(v, 350);
  useEffect(() => setV(value), [value]);
  useEffect(() => { if (d !== value) onChange(d); }, [d]); // eslint-disable-line react-hooks/exhaustive-deps
  const input = <input className={className} type={type} step={step} min={min} max={max} value={v} placeholder={placeholder}
    onChange={(e) => setV(e.target.value)} aria-label={placeholder} />;
  return icon ? <div className="xp-search"><Icon name="search" size={16} />{input}</div> : input;
}

export function MatchMarker({ status, always }: { status: string; always?: boolean }) {
  const t = useT();
  if (status === "conditional") return <span title={t("exp.conditional_hint")}><Pill tone="warn" sm>{t("common.match_conditional")}</Pill></span>;
  if (status === "analyst_confirmed") return <Pill tone="info" sm>{t("common.match_analyst_confirmed")}</Pill>;
  return always ? <Pill tone="ok" sm>{t("common.match_confirmed")}</Pill> : null;
}

export function FixText({ v }: { v: string | null | undefined }) {
  const t = useT();
  return v ? <span className="mono strong">{v}</span> : <span className="muted small">{t("exp.no_fix_short")}</span>;
}

export function TypeIcon({ type }: { type: string | null }) {
  return <Icon name={type === "server" ? "server" : "workstation"} size={16} className="muted" />;
}

export function Crit({ v }: { v: string | null | undefined }) {
  return v ? <Band value={v} sm /> : <span className="muted small">—</span>;
}

/** CVSS / EPSS / KEV score chips (panel and page headers). */
export function ScoreChips({ cvss, cvssVersion, severity, epssV, percentile, kev }: {
  cvss: number | null; cvssVersion?: string | null; severity?: string | null; epssV: number | null;
  percentile?: number | null; kev: boolean;
}) {
  const t = useT();
  return (
    <div className="xp-chips">
      <span className="xp-chip">{t("common.cvss")}{cvssVersion ? ` v${cvssVersion}` : ""}
        <b className={`sev-${severity || "none"}`}>{cvss ?? "—"}</b></span>
      <span className="xp-chip" title={percentile != null ? t("exp.percentile", { p: pct(percentile, 0) }) : undefined}>
        {t("common.epss")}<b className={(epssV ?? 0) >= 0.7 ? "sev-critical" : ""}>{epss(epssV)}</b></span>
      <span className="xp-chip">{t("common.kev")}<b className={kev ? "sev-critical" : "muted"}>{kev ? t("common.yes") : t("common.no")}</b></span>
    </div>
  );
}

export function AssetSplit({ servers, workstations }: { servers: number; workstations: number }) {
  const t = useT();
  const total = servers + workstations || 1;
  return (
    <div className="xp-split">
      {([["server", t("common.servers"), servers], ["workstation", t("common.workstations"), workstations]] as const).map(([k, label, n]) => (
        <div key={k} className="xp-split-row">
          <span className="row" style={{ gap: 6 }}><TypeIcon type={k} />{label}</span>
          <div className="xp-bar"><i className={k} style={{ width: `${(100 * n) / total}%` }} /></div>
          <span className="num strong">{num(n)}</span>
          <span className="muted small num">{((100 * n) / total).toFixed(1)}%</span>
        </div>
      ))}
    </div>
  );
}

// ------------------------------------------------------------------ evidence + risk
export function EvidenceView({ x }: { x: Pick<ExposureDetail, "evidence" | "fixed_version" | "match_status" | "confidence" | "product_cpe"> }) {
  const t = useT();
  const L = useLabel();
  const ev = x.evidence || {};
  return (
    <div className="col gap-4">
      <div>
        <div className="section-title"><Icon name="workstation" size={16} />{t("exp.ev_observed")}</div>
        {ev.observed?.length ? (
          <table className="table xp-mini">
            <thead><tr><th>{t("exp.observed_name")}</th><th>{t("common.version")}</th><th>{t("common.publisher")}</th><th>{t("exp.mapping")}</th></tr></thead>
            <tbody>{ev.observed.map((o, i) => (
              <tr key={i}><td className="strong">{o.raw_name}</td><td className="mono">{o.raw_version ?? "—"}</td>
                <td>{o.publisher ?? "—"}</td>
                <td className="small">{L("exp.method", o.resolution_method)} · {L("exp.res", o.resolution_status)}
                  {o.resolution_confidence != null && <span className="muted"> · {pct(o.resolution_confidence, 0)}</span>}</td></tr>
            ))}</tbody>
          </table>
        ) : <div className="muted small">{t("exp.ev_none")}</div>}
      </div>
      <div>
        <div className="section-title"><Icon name="software_catalog" size={16} />{t("exp.ev_canonical")}</div>
        <Kv items={[
          [t("common.vendor"), ev.canonical?.vendor],
          [t("common.product"), ev.canonical?.product],
          [t("common.version"), ev.canonical && <span className="mono">{ev.canonical.version}{ev.canonical.update ? ` (${ev.canonical.update})` : ""}</span>],
          ["CPE", ev.canonical?.cpe ? <span className="hash">{ev.canonical.cpe}</span> : <span className="hash">{x.product_cpe}</span>],
          [t("exp.mapping_conf"), ev.mapping_confidence != null ? pct(ev.mapping_confidence, 0) : null],
        ]} />
      </div>
      <div>
        <div className="section-title"><Icon name="target" size={16} />{t("exp.ev_matched")}
          <span style={{ marginInlineStart: "auto" }}><MatchMarker status={x.match_status} always /></span></div>
        {ev.matched?.length ? ev.matched.map((m, i) => (
          <div key={i} className={`xp-crit ${m.level}`}>
            <div className="hash">{m.criteria}</div>
            <div className="row wrap small" style={{ gap: 10 }}>
              <span><span className="muted">{t("exp.range")}: </span><b className="mono">{m.range || t("exp.any_version")}</b></span>
              <span className="muted">{t("exp.config_n", { n: m.configuration_index + 1 })} · {L("vuln.shape", m.configuration_shape)}</span>
              <Pill tone={m.level === "confirmed" ? "ok" : m.level === "conditional" ? "warn" : "grey"} sm>{L("exp.level", m.level)}</Pill>
            </div>
            {m.platforms?.length > 0 && <div className="tiny muted">{t("exp.platforms")}: <span className="hash">{m.platforms.join(", ")}</span></div>}
            {m.note && <div className="tiny muted" dir="auto">{m.note}</div>}
          </div>
        )) : <div className="muted small">{t("exp.ev_none")}</div>}
      </div>
      <Kv items={[
        [t("common.first_unaffected"), <FixText v={x.fixed_version} />],
        [t("common.confidence"), x.confidence != null ? pct(x.confidence, 0) : null],
        [t("exp.revision"), ev.vulnerability ? <span>{t("exp.rev_n", { n: ev.vulnerability.revision })} · {ev.vulnerability.vuln_status}
          <div className="tiny muted">{t("exp.source_modified", { at: dateTime(ev.vulnerability.source_last_modified) })}</div></span> : null],
      ]} />
      {x.fixed_version == null && <div className="callout info small"><Icon name="info" />{t("common.no_fix")}</div>}
    </div>
  );
}

export function RiskTable({ risk }: { risk: RiskExplain }) {
  const t = useT();
  const L = useLabel();
  const used = risk.explanation.filter((e) => e.weight !== undefined);
  const adj = risk.explanation.filter((e) => e.weight === undefined);
  const unknown = used.filter((e) => e.status === "unknown");
  return (
    <div className="col">
      <div className="row between">
        <div className="row"><ScoreBubble score={risk.score} band={risk.band} /><Band value={risk.band} /></div>
        <span className="small muted">{t("exp.model", { name: risk.model_name, v: risk.model_version })}</span>
      </div>
      <table className="table xp-mini">
        <thead><tr><th>{t("exp.input")}</th><th className="num">{t("exp.value")}</th><th className="num">{t("exp.weight")}</th>
          <th className="num">{t("exp.contribution")}</th></tr></thead>
        <tbody>{used.map((e) => (
          <tr key={e.input} className={e.status !== "used" ? "xp-dim" : ""}>
            <td><div className="strong">{L("exp.in", e.input)}</div>{e.note && <div className="tiny muted" dir="auto">{e.note}</div>}</td>
            <td className="num">{e.status === "unknown" ? <Pill tone="grey" sm>{t("common.unknown")}</Pill> : e.value != null ? e.value.toFixed(2) : "—"}</td>
            <td className="num">{e.status === "disabled" ? <span className="muted small">{t("exp.disabled")}</span> : e.weight}</td>
            <td className="num strong">{e.status === "used" ? (e.contribution ?? 0).toFixed(1) : "—"}</td>
          </tr>
        ))}</tbody>
      </table>
      {adj.map((e) => <div key={e.input} className="callout warn small"><Icon name="info" /><div><b>{L("exp.in", e.input)}</b> · {e.note}</div></div>)}
      {unknown.length > 0 && <div className="small muted">{t("exp.unknowns", { list: unknown.map((e) => L("exp.in", e.input)).join(", ") })}</div>}
      <div className="tiny muted">{t("exp.risk_formula")}</div>
    </div>
  );
}

// ------------------------------------------------------------------ dialogs
const in365 = () => new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10);
const tomorrow = () => new Date(Date.now() + 864e5).toISOString().slice(0, 10);

interface People { users: { username: string; display_name: string; role: string }[];
  approvers: { username: string; display_name: string; title: string | null }[] }

const usePeople = () => useQuery({ queryKey: ["remediation-people"], queryFn: () => api.get<People>("/remediation/people"),
  staleTime: 300_000 });

function Target({ x }: { x: ExposureRef }) {
  const t = useT();
  return <div className="callout info small"><Icon name="target" /><div>
    <b className="mono">{x.cve_id}</b> · {x.vendor} {x.product} <span className="mono">{x.version}</span>
    <div className="muted">{t("exp.target_assets", { n: num(x.assets) })} · {t("common.fixed_version")}: {x.fixed_version || t("common.no_fix")}</div>
  </div></div>;
}

function useDone(onClose: () => void) {
  const qc = useQueryClient();
  const toast = useToast();
  return (text: ReactNode) => {
    toast(text, "ok");
    ["exposure", "exposures", "exposure-summary", "vulnerability", "vuln-exposure-details"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    onClose();
  };
}

export function TaskModal({ x, onClose }: { x: ExposureRef; onClose: () => void }) {
  const t = useT();
  const people = usePeople();
  const done = useDone(onClose);
  const [f, setF] = useState({ title: "", owner: "", priority: "high", due_date: "", recommended_fix: "" });
  const m = useMutation({
    mutationFn: () => api.post<{ id: number }>("/remediation/tasks", {
      exposure_id: x.id, title: f.title.trim() || undefined, owner: f.owner || undefined, priority: f.priority,
      due_date: f.due_date || undefined, recommended_fix: f.recommended_fix.trim() || undefined }),
    onSuccess: (r) => done(<span>{t("exp.task_created")} <Link to={`/remediation/tasks/${r.id}`}>#{r.id}</Link></span>),
  });
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  return (
    <Modal title={t("exp.create_task")} icon="remediation" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={m.isPending} onClick={() => m.mutate()}>{t("common.create")}</button></>}>
      <div className="col">
        <Target x={x} />
        <div className="form-grid">
          <Field label={t("common.title")} full hint={t("exp.task_title_hint")}>
            <input className="input" value={f.title} onChange={set("title")}
              placeholder={`${x.cve_id} - ${x.vendor} ${x.product} ${x.version}`} /></Field>
          <Field label={t("common.owner")}>
            <select className="select" value={f.owner} onChange={set("owner")}>
              <option value="">{t("exp.unassigned")}</option>
              {people.data?.users.map((u) => <option key={u.username} value={u.username}>{u.display_name} ({u.username})</option>)}
            </select></Field>
          <Field label={t("common.priority")}>
            <select className="select" value={f.priority} onChange={set("priority")}>
              {["critical", "high", "medium", "low"].map((p) => <option key={p} value={p}>{t(`sev.${p}` as Key)}</option>)}
            </select></Field>
          <Field label={t("common.due")}><input className="input" type="date" value={f.due_date} onChange={set("due_date")} /></Field>
          <Field label={t("exp.recommended_fix")} full hint={t("exp.fix_hint")}>
            <textarea className="textarea" value={f.recommended_fix} onChange={set("recommended_fix")}
              placeholder={x.fixed_version ? t("exp.fix_default", { v: x.fixed_version }) : t("exp.fix_default_none")} /></Field>
        </div>
        {m.isError && <div className="callout danger small">{errorText(m.error)}</div>}
      </div>
    </Modal>
  );
}

export function ExceptionModal({ x, onClose }: { x: ExposureRef; onClose: () => void }) {
  const t = useT();
  const { me } = useAuth();
  const people = usePeople();
  const done = useDone(onClose);
  const [f, setF] = useState({ justification: "", compensating_controls: "", expires_at: "", approver: "", note: "" });
  const m = useMutation({
    mutationFn: () => api.post<{ id: number }>("/remediation/exceptions", {
      exposure_id: x.id, justification: f.justification.trim(), compensating_controls: f.compensating_controls.trim() || null,
      expires_at: f.expires_at, approver: f.approver || null, asset_scope: null, note: f.note.trim() || null }),
    onSuccess: (r) => done(<span>{t("exp.exception_requested")} <Link to={`/remediation/exceptions/${r.id}`}>#{r.id}</Link></span>),
  });
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const validDate = f.expires_at >= tomorrow() && f.expires_at <= in365();
  return (
    <Modal title={t("exp.request_exception")} icon="flag" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={m.isPending || f.justification.trim().length < 5 || !validDate}
        onClick={() => m.mutate()}>{t("common.submit")}</button></>}>
      <div className="col">
        <Target x={x} />
        <div className="form-grid">
          <Field label={`${t("exp.justification")} *`} full>
            <textarea className="textarea" value={f.justification} onChange={set("justification")} /></Field>
          <Field label={t("exp.compensating")} full>
            <textarea className="textarea" value={f.compensating_controls} onChange={set("compensating_controls")} /></Field>
          <Field label={`${t("exp.expires")} *`} hint={t("exp.expires_hint")}>
            <input className="input" type="date" min={tomorrow()} max={in365()} value={f.expires_at} onChange={set("expires_at")} /></Field>
          <Field label={t("exp.approver")}>
            <select className="select" value={f.approver} onChange={set("approver")}>
              <option value="">{t("exp.any_approver")}</option>
              {people.data?.approvers.filter((a) => a.username !== me.username).map((a) =>
                <option key={a.username} value={a.username}>{a.display_name}{a.title ? ` · ${a.title}` : ""}</option>)}
            </select></Field>
          <Field label={t("exp.scope")} full><div className="tag">{t("exp.scope_all", { n: num(x.assets) })}</div></Field>
          <Field label={t("common.note")} full><input className="input" value={f.note} onChange={set("note")} /></Field>
        </div>
        {m.isError && <div className="callout danger small">{errorText(m.error)}</div>}
      </div>
    </Modal>
  );
}

/** Create-task / request-exception buttons with their dialogs, gated by permission. */
export function ExposureActions({ x, extra, block }: { x: ExposureRef & { status?: string }; extra?: ReactNode; block?: boolean }) {
  const t = useT();
  const { can } = useAuth();
  const [open, setOpen] = useState<"task" | "exc" | null>(null);
  const closed = x.status === "resolved";
  return (
    <>
      <div className={`xp-actions ${block ? "block" : ""}`}>
        {can("remediation.manage") && <button className="btn primary" disabled={closed} onClick={() => setOpen("task")}>
          <Icon name="remediation" />{t("exp.create_task")}</button>}
        {can("exceptions.request") && <button className="btn outline" disabled={closed} onClick={() => setOpen("exc")}>
          <Icon name="flag" />{t("exp.request_exception")}</button>}
        {extra}
      </div>
      {open === "task" && <TaskModal x={x} onClose={() => setOpen(null)} />}
      {open === "exc" && <ExceptionModal x={x} onClose={() => setOpen(null)} />}
    </>
  );
}

// ------------------------------------------------------------------ panel (explorer side panel)
export function ExposureOverview({ x }: { x: ExposureRow & { epss_date?: string | null } }) {
  const t = useT();
  const L = useLabel();
  return (
    <Kv items={[
      [t("common.cve"), <Link to={`/vulnerabilities/${x.cve_id}`} className="mono">{x.cve_id}</Link>],
      [`${t("common.cvss")}${x.cvss_version ? ` v${x.cvss_version}` : ""}`, x.cvss != null ? <span className="row" style={{ gap: 6 }}>
        <b>{x.cvss}</b><Band value={x.severity} sm /></span> : <span className="muted">{t("exp.no_cvss")}</span>],
      [t("common.epss"), x.epss != null ? <span>{epss(x.epss)} <span className="muted small">({t("exp.percentile", { p: pct(x.epss_percentile, 0) })}{x.epss_date ? ` · ${date(x.epss_date)}` : ""})</span></span> : null],
      [t("common.kev"), x.kev ? <Pill tone="soft-critical" sm>{t("exp.in_kev")}</Pill> : t("common.no")],
      [t("exp.software"), <Link to={`/software/${x.product_id}`}>{x.vendor} {x.product} <span className="mono">{x.version}</span></Link>],
      [t("common.first_unaffected"), <FixText v={x.fixed_version} />],
      [t("exp.match"), <MatchMarker status={x.match_status} always />],
      [t("exp.max_crit"), x.max_criticality ? <Band value={x.max_criticality} sm /> : <span className="muted">{t("common.not_provided")}</span>],
      [t("common.remediation"), L("exp.rem", x.remediation_state)],
      [t("common.exception"), L("exp.exc", x.exception_state)],
      [t("exp.first_detected"), dateTime(x.first_detected_at)],
      [t("common.status"), x.status === "resolved" ? <span>{t("common.state_resolved")} · {dateTime(x.resolved_at)}
        {x.resolution_reason && <div className="tiny muted">{x.resolution_reason}</div>}</span> : t("common.state_open")],
    ]} />
  );
}

export function useExposure(id: number | null) {
  return useQuery({ queryKey: ["exposure", id], queryFn: () => api.get<ExposureDetail>(`/exposures/${id}`), enabled: !!id });
}

export function useExposureAssets(id: number, params: Record<string, string | number | undefined>) {
  return useQuery({ queryKey: ["exposure", id, "assets", params], placeholderData: (p) => p,
    queryFn: () => api.get<Paged<ExposureAsset>>(`/exposures/${id}/assets`, params) });
}

export const toRef = (x: ExposureRow): ExposureRef & { status: string } => ({ id: x.id, cve_id: x.cve_id, vendor: x.vendor,
  product: x.product, version: x.version, fixed_version: x.fixed_version, assets: x.assets, status: x.status });

type PanelTab = "overview" | "evidence" | "risk" | "assets";

export function ExposurePanel({ id, onClose }: { id: number; onClose: () => void }) {
  const t = useT();
  const q = useExposure(id);
  const [tab, setTab] = useState<PanelTab>("overview");
  const assets = useExposureAssets(id, { page_size: 8 });
  return (
    <aside className="card panel xp-panel">
      <Q q={q} rows={10}>{(x) => (
        <>
          <div className="xp-panel-head">
            <div className="row">
              <Band value={x.risk_band} /><span className="small muted">{t("exp.risk_n", { n: x.risk_score ?? "—" })}</span>
              <button className="btn ghost icon-only panel-close" onClick={onClose} aria-label={t("common.close")}><Icon name="close" /></button>
            </div>
            <Link to={`/vulnerabilities/${x.cve_id}`} className="xp-panel-cve">{x.cve_id} <Icon name="external" size={15} /></Link>
            <div className="small" dir="auto" title={x.title || x.description}>{x.title || <span className="muted">{x.description.slice(0, 120)}…</span>}</div>
            <div className="small muted">{x.vendor} {x.product} <span className="mono">{x.version}</span></div>
            <ScoreChips cvss={x.cvss} cvssVersion={x.cvss_version} severity={x.severity} epssV={x.epss} percentile={x.epss_percentile} kev={x.kev} />
          </div>
          <Tabs<PanelTab> value={tab} onChange={setTab} tabs={[
            { key: "overview", label: t("exp.tab_overview") }, { key: "evidence", label: t("exp.tab_evidence") },
            { key: "risk", label: t("exp.tab_risk") }, { key: "assets", label: t("common.assets"), count: x.assets }]} />
          <div className="xp-panel-body">
            {tab === "overview" && <div className="col gap-4">
              <div><div className="section-title">{t("common.description")}</div>
                <div className="small" dir="auto">{x.description}{x.description.length >= 240 && "…"}</div></div>
              <ExposureOverview x={x} />
            </div>}
            {tab === "evidence" && <EvidenceView x={x} />}
            {tab === "risk" && <RiskTable risk={x.risk} />}
            {tab === "assets" && <div className="col">
              <AssetSplit servers={x.servers} workstations={x.workstations} />
              <Q q={assets} rows={4}>{(a) => (
                <div className="col" style={{ gap: 0 }}>
                  {a.items.map((r) => (
                    <Link key={r.asset_id} to={`/assets/${r.asset_id}`} className="list-row xp-link-row">
                      <TypeIcon type={r.asset_type} />
                      <div className="grow"><div className="strong">{r.hostname}</div>
                        <div className="tiny muted">{r.os ?? "—"} · {r.business_unit ?? "—"}</div></div>
                      {r.excepted && <Pill tone="purple" sm>{t("exp.excepted")}</Pill>}
                      <Crit v={r.criticality} />
                    </Link>
                  ))}
                  {a.total > a.items.length && <Link to={`/exposures/${x.id}`} className="small mt-2">{t("exp.all_assets", { n: num(a.total) })}</Link>}
                </div>
              )}</Q>
            </div>}
          </div>
          <div className="xp-panel-foot">
            <ExposureActions x={toRef(x)} block extra={<Link to={`/exposures/${x.id}`} className="btn"><Icon name="external" />{t("exp.open_detail")}</Link>} />
          </div>
        </>
      )}</Q>
    </aside>
  );
}

export function TasksList({ tasks }: { tasks: ExposureDetail["tasks"] }) {
  const t = useT();
  const L = useLabel();
  if (!tasks.length) return <div className="empty small">{t("exp.no_tasks")}</div>;
  return <DataTable rows={tasks} rowKey={(r) => r.id} columns={[
    { key: "title", header: t("common.title"), render: (r) => <Link to={`/remediation/tasks/${r.id}`}>{r.title}</Link> },
    { key: "status", header: t("common.status"), render: (r) => <Pill tone={r.status === "completed" ? "ok" : r.status === "blocked" ? "bad" : "info"} sm>{L("exp.task", r.status)}</Pill> },
    { key: "prio", header: t("common.priority"), render: (r) => r.priority ? <Band value={r.priority} sm /> : "—" },
    { key: "owner", header: t("common.owner"), render: (r) => r.owner ?? <span className="muted">{t("exp.unassigned")}</span> },
    { key: "due", header: t("common.due"), render: (r) => date(r.due_date) },
  ]} />;
}

export function ExceptionsList({ items }: { items: ExposureDetail["exceptions"] }) {
  const t = useT();
  const L = useLabel();
  if (!items.length) return <div className="empty small">{t("exp.no_exceptions")}</div>;
  return <DataTable rows={items} rowKey={(r) => r.id} columns={[
    { key: "id", header: "#", render: (r) => <Link to={`/remediation/exceptions/${r.id}`}>#{r.id}</Link> },
    { key: "status", header: t("common.status"), render: (r) => <Pill tone={r.status === "approved" ? "purple" : r.status === "requested" ? "warn" : "grey"} sm>{L("exp.excst", r.status)}</Pill> },
    { key: "by", header: t("exp.requested_by"), render: (r) => r.requested_by },
    { key: "scope", header: t("exp.scope"), render: (r) => r.scope === "all" ? t("exp.scope_all_short") : t("exp.scope_n", { n: r.scope }) },
    { key: "exp", header: t("exp.expires"), render: (r) => date(r.expires_at) },
  ]} />;
}

export function EventsTimeline({ events }: { events: ExposureDetail["events"] }) {
  const t = useT();
  const L = useLabel();
  if (!events.length) return <div className="empty small">{t("common.empty")}</div>;
  const tone = (e: string) => e === "detected" || e === "reopened" ? "critical" : e === "resolved" ? "low"
    : e.startsWith("exception") ? "purple" : e.startsWith("remediation") ? "" : "grey";
  return (
    <div className="timeline">
      {events.map((e, i) => (
        <div key={i} className={`ev ${tone(e.event)}`}>
          <div className="row between"><b className="small">{L("exp.ev", e.event)}</b><span className="tiny muted">{dateTime(e.at)}</span></div>
          <div className="tiny muted">{[e.cause_type && L("exp.cause", e.cause_type), e.cause_ref].filter(Boolean).join(" · ")}</div>
        </div>
      ))}
    </div>
  );
}

export function ExposureAssetsCard({ id, total, title }: { id: number; total: number; title?: ReactNode }) {
  const t = useT();
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(15);
  const dq = useDebounced(q);
  const a = useExposureAssets(id, { q: dq || undefined, asset_type: type || undefined, page, page_size: size });
  return (
    <Card title={title ?? t("exp.affected_assets")} subtitle={t("exp.affected_assets_sub", { n: num(total) })} icon="assets" bodyClass="" actions={<>
      <div className="xp-search" style={{ maxWidth: 240 }}><Icon name="search" size={16} />
        <input className="input" value={q} placeholder={t("exp.search_assets")} onChange={(e) => { setQ(e.target.value); setPage(1); }} /></div>
      <select className="select" style={{ width: 150, height: 32 }} value={type} onChange={(e) => { setType(e.target.value); setPage(1); }}>
        <option value="">{t("common.all")}</option><option value="server">{t("common.servers")}</option>
        <option value="workstation">{t("common.workstations")}</option></select></>}>
      <DataTable rows={a.data?.items} loading={a.isLoading} rowKey={(r) => r.asset_id} columns={[
        { key: "host", header: t("common.hostname"), render: (r) => <span className="row nowrap" style={{ gap: 6 }}><TypeIcon type={r.asset_type} />
          <Link to={`/assets/${r.asset_id}`} className="strong">{r.hostname}</Link></span> },
        { key: "os", header: t("common.os"), render: (r) => <span className="xp-clip" style={{ maxWidth: 170 }} title={r.os ?? ""}>{r.os ?? "—"}</span> },
        { key: "bu", header: t("common.business_unit"), render: (r) => <span className="nowrap">{r.business_unit ?? "—"}</span> },
        { key: "env", header: t("common.environment"), render: (r) => r.environment ?? "—" },
        { key: "crit", header: t("common.criticality"), render: (r) => <Crit v={r.criticality} /> },
        { key: "obs", header: t("exp.observed_as"), render: (r) => <div className="xp-cell2"><span className="xp-clip" style={{ maxWidth: 180 }} title={r.observed_name}>{r.observed_name}</span>
          <div className="sub mono">{r.observed_version ?? "—"}</div></div> },
        { key: "path", header: t("exp.install_path"), render: (r) => <span className="hash xp-clip" style={{ maxWidth: 150 }} title={r.install_path ?? ""}>{r.install_path ?? "—"}</span> },
        { key: "exc", header: t("common.exception"), render: (r) => r.excepted ? <Pill tone="purple" sm>{t("exp.excepted")}</Pill> : <span className="muted small">—</span> },
        { key: "seen", header: t("common.last_seen"), render: (r) => <span className="small">{ago(r.last_seen)}</span> },
      ]} />
      {a.data && a.data.total > 0 && <Pager page={page} pages={a.data.pages} total={a.data.total} pageSize={size} onPage={setPage}
        onPageSize={(n) => { setSize(n); setPage(1); }} />}
    </Card>
  );
}
