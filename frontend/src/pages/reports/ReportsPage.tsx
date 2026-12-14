import { useMutation, useQuery, useQueryClient, type UseQueryResult } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { BarList, Donut, Legend, Sparkline, TrendArea, TrendLines, VBars } from "../../components/charts";
import { Icon } from "../../components/Icon";
import { Card, Confirm, DataTable, Field, Modal, PageHead, Pill, Q, Switch, Tabs, errorText, useToast, type Tone } from "../../components/ui";
import type { Key } from "../../i18n";
import { api, href } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { bytes, dateTime, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import "./reports.css";

interface Analytics {
  days: number;
  kpis: { open: number; new: number; remediated: number; kev_vulnerabilities: number; sla_compliance_percent: number | null;
    mttr: { resolved: number; mean_days: number | null; median_days: number | null; window_days: number } };
  trend: Record<string, number | string>[];
  movement: { day: string; new: number; resolved: number }[];
  asset_types: { asset_type: string; exposures: number; assets: number }[];
  top_products: { id: number; vendor: string; product: string; exposures: number; affected_assets: number; vulnerabilities: number }[];
  time_to_remediate: { bucket: string; count: number }[];
  mapping_quality: { by_status: Record<string, number>; installations_by_status: Record<string, number>; mapped_percent: number; total: number };
}
interface Template { key: string; name: string; description: string; formats: string[] }
interface Run { id: number; template: string; name: string; format: string; status: string; requested_by: string; created_at: string;
  finished_at: string | null; size: number | null; error: string | null; schedule_id: number | null; delivery: Record<string, unknown> | null }
interface Schedule { id: number; name: string; template: string; format: string; cadence: string; weekday: number | null;
  day_of_month: number | null; hour_utc: number; recipients: string[]; enabled: boolean; next_run_at: string | null;
  last_run_at: string | null; smtp_configured: boolean }

const PERIODS = [7, 30, 90, 180];
const TPL_ICON: Record<string, [string, Tone]> = {
  executive_summary: ["reports", "blue"], operational: ["list", "low"], weekly_trend: ["target", "purple"],
  remediation_status: ["remediation", "high"], kev_exposure: ["kev", "critical"], mapping_quality: ["mapping_review", "blue"],
  feed_health: ["bundle_imports", "low"], exception_report: ["flag", "purple"] };
const MAP_COLORS: Record<string, string> = { auto: "--low", approved: "--blue", pending: "--medium", needs_review: "--high", rejected: "--critical",
  unmapped: "#8A9BB0", ignored: "#B9C6D6" };

export default function ReportsPage() {
  const t = useT();
  const [days, setDays] = useState(30);
  const q = useQuery({ queryKey: ["rep-analytics", days], queryFn: () => api.get<Analytics>("/reports/analytics", { days }), placeholderData: (p) => p });
  const [gen, setGen] = useState<string | null>(null);
  return (
    <>
      <PageHead title={t("rep.title")} subtitle={t("rep.subtitle")} meta={<>
        <div><div>{dateTime(new Date().toISOString())}</div><div>{t("app.data_from_bundle")}</div></div>
        <select className="select" style={{ width: 150 }} value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label={t("rep.period")}>
          {PERIODS.map((d) => <option key={d} value={d}>{t("common.last_n_days", { n: d })}</option>)}
        </select></>} />
      <Q q={q} rows={10}>{(d) => <Charts d={d} />}</Q>
      <div className="grid cols-main-side" style={{ alignItems: "start" }}>
        <ReportCenter onGenerate={setGen} />
        <TemplatesCard onGenerate={setGen} />
      </div>
      {gen && <GenerateDialog template={gen} onClose={() => setGen(null)} />}
    </>
  );
}

function SparkKpi({ icon, tone, label, value, note, data, k, color }: { icon: string; tone: Tone; label: string; value: string; note: string;
  data: Record<string, unknown>[]; k?: string; color: string }) {
  return (
    <div className="card rep-kpi">
      <div className="kpi">
        <div className={`tile tone-${tone}`}><Icon name={icon} /></div>
        <div className="grow"><div className="label">{label}</div><div className="value">{value}</div><div className="note">{note}</div></div>
      </div>
      <div className="rep-spark">{k && data.length > 1 ? <Sparkline data={data} dataKey={k} color={color} height={38} /> : null}</div>
    </div>
  );
}

function Charts({ d }: { d: Analytics }) {
  const t = useT();
  const k = d.kpis;
  const trend = d.trend;
  const at = d.asset_types;
  const atTotal = at.reduce((a, b) => a + b.exposures, 0);
  const atColor = (x: string) => (x === "server" ? "#22B8D6" : "--blue");
  const ttrTotal = d.time_to_remediate.reduce((a, b) => a + b.count, 0);
  const mq = d.mapping_quality;
  const empty = <div className="empty">{t("rep.trend_empty")}</div>;
  return (
    <>
      <div className="kpis">
        <SparkKpi icon="critical" tone="critical" label={t("rep.kpi.open")} value={num(k.open)} note={t("rep.kpi.open_note")} data={trend} k="exposures_open" color="--critical" />
        <SparkKpi icon="list" tone="blue" label={t("rep.kpi.new")} value={num(k.new)} note={t("rep.kpi.period", { n: d.days })} data={trend} k="exposures_detected_today" color="--blue" />
        <SparkKpi icon="check_circle" tone="low" label={t("rep.kpi.remediated")} value={num(k.remediated)} note={t("rep.kpi.remediated_note", { n: d.days })} data={trend} k="exposures_resolved_today" color="--low" />
        <SparkKpi icon="clock" tone="purple" label={t("rep.kpi.mttr")} value={k.mttr.mean_days === null ? t("rep.na") : t("rep.days", { n: num(k.mttr.mean_days, 1) })}
          note={k.mttr.mean_days === null ? t("rep.kpi.mttr_none") : t("rep.kpi.mttr_note", { n: num(k.mttr.resolved), m: num(k.mttr.median_days, 1) })} data={trend} color="--purple" />
        <SparkKpi icon="kev" tone="high" label={t("rep.kpi.kev")} value={num(k.kev_vulnerabilities)} note={t("rep.kpi.kev_note")} data={trend} k="kev_vulnerabilities" color="--high" />
        <SparkKpi icon="shield" tone="blue" label={t("rep.kpi.sla")} value={k.sla_compliance_percent === null ? t("rep.na") : `${num(k.sla_compliance_percent, 1)}%`}
          note={t("rep.kpi.sla_note")} data={trend} color="--blue" />
      </div>

      <div className="grid rep-row1" style={{ marginBottom: 14 }}>
        <Card title={t("rep.exposure_trend")} subtitle={t("rep.exposure_trend_sub")} icon="target" actions={
          <Legend items={[{ label: t("sev.critical"), color: "--critical" }, { label: t("sev.high"), color: "--high" },
            { label: t("sev.medium"), color: "--medium" }, { label: t("sev.low"), color: "--low" }]} />}>
          {trend.length > 1 ? <TrendArea data={trend} height={240} series={[
            { key: "exposures_open_critical", label: t("sev.critical"), color: "--critical" },
            { key: "exposures_open_high", label: t("sev.high"), color: "--high" },
            { key: "exposures_open_medium", label: t("sev.medium"), color: "--medium" },
            { key: "exposures_open_low", label: t("sev.low"), color: "--low" }]} /> : empty}
        </Card>
        <Card title={t("rep.asset_types")} subtitle={t("rep.asset_types_sub")} icon="assets">
          <div className="row" style={{ alignItems: "center" }}>
            <div style={{ flex: "1 1 58%" }}><Donut height={200} center={num(atTotal)} centerLabel={t("rep.open_exposures")}
              data={at.map((a) => ({ label: t(`common.${a.asset_type}` as Key), value: a.exposures, color: atColor(a.asset_type) }))} /></div>
            <div className="col" style={{ flex: "1 1 42%" }}>
              {at.length === 0 && <span className="small muted">{t("common.empty")}</span>}
              {at.map((a) => (
                <div key={a.asset_type} className="row" style={{ alignItems: "flex-start" }}>
                  <i className="dot" style={{ background: atColor(a.asset_type).startsWith("--") ? `var(${atColor(a.asset_type)})` : atColor(a.asset_type), marginTop: 5 }} />
                  <div><div className="small strong">{t(`common.${a.asset_type}` as Key)}</div>
                    <div className="small muted">{num(a.exposures)} ({atTotal ? ((100 * a.exposures) / atTotal).toFixed(1) : "0.0"}%)</div>
                    <div className="tiny muted">{t("rep.n_assets", { n: num(a.assets) })}</div></div>
                </div>
              ))}
            </div>
          </div>
          <div className="tiny muted mt-2">{t("rep.asset_types_note")}</div>
        </Card>
        <Card title={t("rep.top_products")} subtitle={t("rep.top_products_sub")} icon="reports">
          {d.top_products.length ? <BarList items={[...d.top_products].sort((a, b) => b.exposures - a.exposures).map((p) => ({
            label: `${p.vendor} ${p.product}`, value: p.exposures, to: `/exposures?product_id=${p.id}` }))} /> : <div className="empty">{t("common.empty")}</div>}
        </Card>
      </div>

      <div className="grid rep-row2" style={{ marginBottom: 14 }}>
        <Card title={t("rep.kev_trend")} subtitle={t("rep.kev_trend_sub")} icon="kev" >
          <div style={{ marginBottom: 6 }}><Legend items={[{ label: t("rep.kev_vulns"), color: "--critical" }, { label: t("rep.kev_exposures"), color: "#F28B82" }]} /></div>
          {trend.length > 1 ? <TrendLines data={trend} height={210} series={[
            { key: "kev_vulnerabilities", label: t("rep.kev_vulns"), color: "--critical" },
            { key: "kev_exposures", label: t("rep.kev_exposures"), color: "#F28B82" }]} /> : empty}
        </Card>
        <Card title={t("rep.ttr")} subtitle={t("rep.ttr_sub", { n: d.days })} icon="clock">
          {ttrTotal ? <>
            <VBars height={180} data={d.time_to_remediate.map((b, i) => ({ label: t(`rep.ttr.${i}` as Key), value: b.count,
              color: ["--low", "--blue", "--high", "--critical"][i] }))} />
            <div className="rep-ttr-pct">{d.time_to_remediate.map((b, i) => <span key={b.bucket} style={{ color: `var(${["--low-text", "--blue", "--high-text", "--critical-text"][i]})` }}>
              {((100 * b.count) / ttrTotal).toFixed(0)}%</span>)}</div>
          </> : <div className="empty">{t("rep.ttr_empty")}</div>}
        </Card>
        <Card title={t("rep.movement")} subtitle={t("rep.movement_sub")} icon="refresh" >
          <div style={{ marginBottom: 6 }}><Legend items={[{ label: t("rep.new"), color: "--critical" }, { label: t("rep.resolved"), color: "--low" }]} /></div>
          {d.movement.length > 0 ? <TrendLines data={d.movement} height={210} series={[
            { key: "new", label: t("rep.new"), color: "--critical" }, { key: "resolved", label: t("rep.resolved"), color: "--low" }]} /> : empty}
        </Card>
        <Card title={t("rep.mapping")} subtitle={t("rep.mapping_sub")} icon="mapping_review">
          <div className="row" style={{ alignItems: "baseline", gap: 8 }}><b style={{ fontSize: 28 }}>{num(mq.mapped_percent, 1)}%</b>
            <span className="small muted">{t("rep.mapped_of", { n: num(mq.total) })}</span></div>
          <div className="rep-stack">{Object.entries(mq.by_status).map(([k2, v]) => <i key={k2} title={`${k2}: ${v}`}
            style={{ width: `${(100 * v) / (mq.total || 1)}%`, background: (MAP_COLORS[k2] || "#8A9BB0").startsWith("--") ? `var(${MAP_COLORS[k2]})` : MAP_COLORS[k2] || "#8A9BB0" }} />)}</div>
          <table className="rep-mini">
            <thead><tr><th>{t("common.status")}</th><th className="num">{t("rep.identities")}</th><th className="num">{t("rep.installations")}</th></tr></thead>
            <tbody>{Object.entries(mq.by_status).sort((a, b) => b[1] - a[1]).map(([k2, v]) => (
              <tr key={k2}><td><i className="dot" style={{ background: (MAP_COLORS[k2] || "#8A9BB0").startsWith("--") ? `var(${MAP_COLORS[k2]})` : MAP_COLORS[k2] || "#8A9BB0" }} /> {statusLabel(t, k2)}</td>
                <td className="num">{num(v)}</td><td className="num">{num(mq.installations_by_status[k2])}</td></tr>))}</tbody>
          </table>
        </Card>
      </div>
    </>
  );
}

function statusLabel(t: ReturnType<typeof useT>, s: string) {
  const k = `rep.ms.${s}` as Key;
  const v = t(k);
  return v === k ? s : v;
}

// ------------------------------------------------------------------ report center
function useTemplates() {
  return useQuery({ queryKey: ["rep-templates"], queryFn: () => api.get<Template[]>("/reports/templates"), staleTime: 600_000 });
}

function ReportCenter({ onGenerate }: { onGenerate: (k: string) => void }) {
  const t = useT();
  const [tab, setTab] = useState<"scheduled" | "templates" | "exports">("scheduled");
  const sch = useQuery({ queryKey: ["rep-schedules"], queryFn: () => api.get<Schedule[]>("/reports/schedules") });
  const runs = useQuery({ queryKey: ["rep-runs"], queryFn: () => api.get<Run[]>("/reports/runs", { limit: 50 }),
    refetchInterval: (q) => (q.state.data?.some((r) => ["queued", "running"].includes(r.status)) ? 3000 : 30_000) });
  const tpl = useTemplates();
  return (
    <Card title={t("rep.center")} subtitle={t("rep.center_sub")} icon="reports" bodyClass="">
      <Tabs value={tab} onChange={setTab} tabs={[
        { key: "scheduled", label: t("rep.tab.scheduled"), count: sch.data?.length },
        { key: "templates", label: t("rep.tab.templates"), count: tpl.data?.length },
        { key: "exports", label: t("rep.tab.exports"), count: runs.data?.length },
      ]} />
      {tab === "scheduled" && <Schedules q={sch} templates={tpl.data || []} />}
      {tab === "templates" && <Q q={tpl}>{(list) => <TemplateTable list={list} runs={runs.data || []} onGenerate={onGenerate} />}</Q>}
      {tab === "exports" && <Q q={runs}>{(list) => <RunsTable runs={list} />}</Q>}
    </Card>
  );
}

function FmtIcon({ f }: { f: string }) {
  return <span className={`rep-fmt ${f}`}>{f.toUpperCase()}</span>;
}

function RunStatus({ s }: { s: string }) {
  const t = useT();
  const tone: Record<string, string> = { completed: "ok", failed: "bad", running: "info", queued: "grey" };
  return <Pill tone={tone[s] || "grey"} sm>{t(`common.${s}` as Key) || s}</Pill>;
}

function RunsTable({ runs }: { runs: Run[] }) {
  const t = useT();
  return (
    <DataTable rows={runs} rowKey={(r) => r.id} empty={t("rep.no_runs")} maxHeight={420} columns={[
      { key: "name", header: t("rep.report"), render: (r) => <div><div className="strong">{t(`rep.tpl.${r.template}` as Key)}</div>
        <div className="sub">#{r.id}{r.schedule_id ? ` · ${t("rep.scheduled_run")}` : ""}</div></div> },
      { key: "fmt", header: t("rep.format"), render: (r) => <FmtIcon f={r.format} /> },
      { key: "by", header: t("rep.requested_by"), render: (r) => <span className="small">{r.requested_by}</span> },
      { key: "at", header: t("common.created"), render: (r) => <span className="small nowrap">{dateTime(r.created_at)}</span> },
      { key: "size", header: t("rep.size"), num: true, render: (r) => <span className="small">{bytes(r.size)}</span> },
      { key: "st", header: t("common.status"), render: (r) => <span title={r.error || ""}><RunStatus s={r.status} /></span> },
      { key: "dl", header: "", render: (r) => r.status === "completed"
        ? <a className="btn sm" href={href(`/reports/runs/${r.id}/download`)}><Icon name="download" />{t("common.download")}</a>
        : r.error ? <span className="tiny ellipsis" style={{ display: "block", maxWidth: 160, color: "var(--critical-text)" }} title={r.error}>{r.error}</span> : null },
    ]} />
  );
}

function TemplateTable({ list, runs, onGenerate }: { list: Template[]; runs: Run[]; onGenerate: (k: string) => void }) {
  const t = useT();
  const { can } = useAuth();
  return (
    <DataTable rows={list} rowKey={(r) => r.key} columns={[
      { key: "n", header: t("rep.template"), render: (r) => <div><div className="strong">{t(`rep.tpl.${r.key}` as Key)}</div>
        <div className="sub">{t(`rep.tpl.${r.key}_d` as Key)}</div></div> },
      { key: "f", header: t("rep.formats"), render: (r) => <span className="row" style={{ gap: 4 }}>{r.formats.map((f) => <FmtIcon key={f} f={f} />)}</span> },
      { key: "last", header: t("rep.last_generated"), render: (r) => { const last = runs.find((x) => x.template === r.key && x.status === "completed");
        return last ? <a href={href(`/reports/runs/${last.id}/download`)} className="small nowrap">{dateTime(last.finished_at)}</a> : <span className="muted">—</span>; } },
      { key: "g", header: "", render: (r) => can("reports.manage") ? <button className="btn sm outline" onClick={() => onGenerate(r.key)}>{t("rep.generate")}</button> : null },
    ]} />
  );
}

function TemplatesCard({ onGenerate }: { onGenerate: (k: string) => void }) {
  const t = useT();
  const { can } = useAuth();
  const tpl = useTemplates();
  return (
    <Card title={t("rep.templates")} subtitle={t("rep.templates_sub")} icon="list">
      <Q q={tpl}>{(list) => <div className="col" style={{ gap: 0 }}>{list.map((x) => {
        const [icon, tone] = TPL_ICON[x.key] || ["reports", "blue"];
        return (
          <div key={x.key} className="list-row rep-tpl">
            <span className={`rep-tpl-ic tone-${tone}`}><Icon name={icon} /></span>
            <div className="grow"><div className="strong small">{t(`rep.tpl.${x.key}` as Key)}</div><div className="tiny muted">{t(`rep.tpl.${x.key}_d` as Key)}</div></div>
            {can("reports.manage") && <button className="btn sm outline" onClick={() => onGenerate(x.key)}>{t("rep.generate")}</button>}
          </div>);
      })}</div>}</Q>
    </Card>
  );
}

function GenerateDialog({ template, onClose }: { template: string; onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const [fmt, setFmt] = useState("pdf");
  const [runId, setRunId] = useState<number | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const m = useMutation({ mutationFn: () => api.post<{ run_id: number }>("/reports/generate", { template, format: fmt, params: {} }),
    onSuccess: (r) => { setRunId(r.run_id); qc.invalidateQueries({ queryKey: ["rep-runs"] }); }, onError: (e) => setErr(errorText(e)) });
  const run = useQuery({ queryKey: ["rep-run", runId], enabled: runId !== null, queryFn: () => api.get<Run>(`/reports/runs/${runId}`),
    refetchInterval: (q) => (q.state.data && ["completed", "failed"].includes(q.state.data.status) ? false : 1500) });
  const r = run.data;
  const done = r?.status === "completed";
  useEffect(() => { if (done || r?.status === "failed") qc.invalidateQueries({ queryKey: ["rep-runs"] }); }, [done, r?.status, qc]);
  return (
    <Modal title={t("rep.generate_title", { name: t(`rep.tpl.${template}` as Key) })} icon="reports" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.close")}</button>
      {runId === null && <button className="btn primary" disabled={m.isPending} onClick={() => m.mutate()}>{t("rep.generate")}</button>}
      {done && <a className="btn primary" href={href(`/reports/runs/${runId}/download`)}><Icon name="download" />{t("common.download")}</a>}
    </>}>
      <div className="col">
        <div className="small muted">{t(`rep.tpl.${template}_d` as Key)}</div>
        <Field label={t("rep.format")}>
          <div className="chips">{["pdf", "csv", "xlsx"].map((f) => <button key={f} type="button" disabled={runId !== null}
            className={`chip ${fmt === f ? "on" : ""}`} onClick={() => setFmt(f)}><FmtIcon f={f} />{t(`rep.fmt.${f}` as Key)}</button>)}</div>
        </Field>
        {runId !== null && (
          <div className={`callout ${done ? "ok" : r?.status === "failed" ? "danger" : "info"}`}>
            <Icon name={done ? "check_circle" : r?.status === "failed" ? "x_circle" : "hourglass"} />
            <div className="grow">
              <div><b>{t("rep.run_n", { id: runId })}</b> · <RunStatus s={r?.status || "queued"} /></div>
              <div className="small">{done ? t("rep.ready", { size: bytes(r?.size) }) : r?.status === "failed" ? r.error : t("rep.waiting")}</div>
            </div>
          </div>
        )}
        <div className="tiny muted">{t("rep.freshness_note")}</div>
        {err && <div className="callout danger small">{err}</div>}
      </div>
    </Modal>
  );
}

// ------------------------------------------------------------------ schedules
const WEEKDAYS = [0, 1, 2, 3, 4, 5, 6];

function cadenceText(t: ReturnType<typeof useT>, s: Schedule) {
  const h = `${String(s.hour_utc).padStart(2, "0")}:00 UTC`;
  if (s.cadence === "daily") return t("rep.cad.daily_at", { h });
  if (s.cadence === "weekly") return t("rep.cad.weekly_at", { d: t(`rep.wd.${s.weekday ?? 0}` as Key), h });
  return t("rep.cad.monthly_at", { d: s.day_of_month ?? 1, h });
}

function Schedules({ q, templates }: { q: UseQueryResult<Schedule[]>; templates: Template[] }) {
  const t = useT();
  const toast = useToast();
  const qc = useQueryClient();
  const { can } = useAuth();
  const [edit, setEdit] = useState<Schedule | "new" | null>(null);
  const [del, setDel] = useState<Schedule | null>(null);
  const manage = can("reports.manage");
  const inval = () => qc.invalidateQueries({ queryKey: ["rep-schedules"] });
  const toggle = useMutation({ mutationFn: (s: Schedule) => api.put(`/reports/schedules/${s.id}`, { ...strip(s), enabled: !s.enabled }),
    onSuccess: inval, onError: (e) => toast(errorText(e), "error") });
  const rm = useMutation({ mutationFn: (s: Schedule) => api.del(`/reports/schedules/${s.id}`),
    onSuccess: () => { setDel(null); inval(); toast(t("rep.schedule_deleted")); }, onError: (e) => toast(errorText(e), "error") });
  const smtp = q.data?.[0]?.smtp_configured;
  return (
    <>
      <div className="rep-tab-head">
        <div className={`callout ${smtp ? "ok" : "info"} small grow`} style={{ padding: "8px 12px" }}>
          <Icon name={smtp ? "check_circle" : "info"} />
          <div>{smtp === undefined ? t("rep.smtp_unknown") : smtp ? t("rep.smtp_on") : t("rep.smtp_off")}</div>
        </div>
        {manage && <button className="btn primary" onClick={() => setEdit("new")}>+ {t("rep.new_schedule")}</button>}
      </div>
      <Q q={q}>{(list) => (
        <DataTable rows={list} rowKey={(r) => r.id} empty={t("rep.no_schedules")} columns={[
          { key: "n", header: t("rep.report_name"), render: (r) => <div><div className="strong">{r.name}</div><div className="sub">{t(`rep.tpl.${r.template}` as Key)}</div></div> },
          { key: "c", header: t("rep.schedule"), render: (r) => <span className="small nowrap">{cadenceText(t, r)}</span> },
          { key: "f", header: t("rep.format"), render: (r) => <FmtIcon f={r.format} /> },
          { key: "r", header: t("rep.recipients"), render: (r) => r.recipients.length ? <span className="small ellipsis" style={{ display: "block", maxWidth: 180 }}
            title={r.recipients.join(", ")}>{r.recipients.join(", ")}{!r.smtp_configured && <span className="muted"> ({t("rep.not_sent")})</span>}</span>
            : <span className="small muted">{t("rep.stored_only")}</span> },
          { key: "nx", header: t("rep.next_run"), render: (r) => <span className="small nowrap">{r.enabled ? dateTime(r.next_run_at) : "—"}</span> },
          { key: "ls", header: t("rep.last_run"), render: (r) => <span className="small nowrap">{dateTime(r.last_run_at)}</span> },
          { key: "s", header: t("common.status"), render: (r) => manage ? <Switch on={r.enabled} onChange={() => toggle.mutate(r)} label={t("common.enabled")} />
            : <Pill tone={r.enabled ? "ok" : "grey"} sm>{r.enabled ? t("rep.scheduled") : t("common.disabled")}</Pill> },
          { key: "a", header: "", render: (r) => manage ? <span className="row nowrap" style={{ gap: 2 }}>
            <button className="btn ghost sm icon-only" title={t("common.edit")} onClick={() => setEdit(r)}><Icon name="edit" /></button>
            <button className="btn ghost sm icon-only" title={t("common.delete")} onClick={() => setDel(r)}><Icon name="trash" /></button></span> : null },
        ]} />
      )}</Q>
      {edit && <ScheduleModal initial={edit === "new" ? null : edit} templates={templates} smtp={!!smtp} onClose={() => setEdit(null)} />}
      {del && <Confirm danger title={t("rep.delete_schedule")} message={t("rep.delete_schedule_q", { name: del.name })} busy={rm.isPending}
        confirmLabel={t("common.delete")} onClose={() => setDel(null)} onConfirm={() => rm.mutate(del)} />}
    </>
  );
}

function strip(s: Schedule) {
  return { name: s.name, template: s.template, format: s.format, cadence: s.cadence, weekday: s.weekday, day_of_month: s.day_of_month,
    hour_utc: s.hour_utc, recipients: s.recipients, enabled: s.enabled };
}

function ScheduleModal({ initial, templates, smtp, onClose }: { initial: Schedule | null; templates: Template[]; smtp: boolean; onClose: () => void }) {
  const t = useT();
  const toast = useToast();
  const qc = useQueryClient();
  const [f, setF] = useState(initial ? strip(initial) : { name: "", template: templates[0]?.key || "executive_summary", format: "pdf",
    cadence: "weekly", weekday: 0, day_of_month: 1, hour_utc: 6, recipients: [] as string[], enabled: true });
  const [rcpt, setRcpt] = useState(f.recipients.join(", "));
  const [err, setErr] = useState<string | null>(null);
  const m = useMutation({
    mutationFn: () => {
      const body = { ...f, name: f.name.trim(), recipients: rcpt.split(/[,;\s]+/).map((x) => x.trim()).filter(Boolean) };
      return initial ? api.put(`/reports/schedules/${initial.id}`, body) : api.post("/reports/schedules", body);
    },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["rep-schedules"] }); toast(t("common.saved")); onClose(); },
    onError: (e) => setErr(errorText(e)),
  });
  return (
    <Modal title={initial ? t("rep.edit_schedule") : t("rep.new_schedule")} icon="calendar" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={!f.name.trim() || m.isPending} onClick={() => m.mutate()}>{t("common.save")}</button>
    </>}>
      <div className="form-grid">
        <Field label={t("rep.report_name")} full><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} autoFocus /></Field>
        <Field label={t("rep.template")}><select className="select" value={f.template} onChange={(e) => setF({ ...f, template: e.target.value })}>
          {templates.map((x) => <option key={x.key} value={x.key}>{t(`rep.tpl.${x.key}` as Key)}</option>)}</select></Field>
        <Field label={t("rep.format")}><select className="select" value={f.format} onChange={(e) => setF({ ...f, format: e.target.value })}>
          {["pdf", "csv", "xlsx"].map((x) => <option key={x} value={x}>{x.toUpperCase()}</option>)}</select></Field>
        <Field label={t("rep.cadence")}><select className="select" value={f.cadence} onChange={(e) => setF({ ...f, cadence: e.target.value })}>
          {["daily", "weekly", "monthly"].map((x) => <option key={x} value={x}>{t(`rep.cad.${x}` as Key)}</option>)}</select></Field>
        {f.cadence === "weekly" && <Field label={t("rep.weekday")}><select className="select" value={f.weekday ?? 0} onChange={(e) => setF({ ...f, weekday: Number(e.target.value) })}>
          {WEEKDAYS.map((d) => <option key={d} value={d}>{t(`rep.wd.${d}` as Key)}</option>)}</select></Field>}
        {f.cadence === "monthly" && <Field label={t("rep.day_of_month")} hint={t("rep.dom_hint")}><input className="input" type="number" min={1} max={28}
          value={f.day_of_month ?? 1} onChange={(e) => setF({ ...f, day_of_month: Number(e.target.value) })} /></Field>}
        {f.cadence === "daily" && <div />}
        <Field label={t("rep.hour_utc")}><select className="select" value={f.hour_utc} onChange={(e) => setF({ ...f, hour_utc: Number(e.target.value) })}>
          {Array.from({ length: 24 }, (_, h) => <option key={h} value={h}>{String(h).padStart(2, "0")}:00 UTC</option>)}</select></Field>
        <Field label={t("rep.enabled")}><Switch on={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} label={t("rep.enabled")} /></Field>
        <Field label={t("rep.recipients")} full hint={smtp ? t("rep.recipients_hint_on") : t("rep.recipients_hint_off")}>
          <input className="input" value={rcpt} placeholder="sec-ops@example.local" onChange={(e) => setRcpt(e.target.value)} /></Field>
      </div>
      {err && <div className="callout danger small mt-3">{err}</div>}
    </Modal>
  );
}
