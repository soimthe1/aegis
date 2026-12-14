import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Card, CopyText, DataTable, Kpi, Kv, Modal, PageHead, Pager, Pill, Q, errorText, useToast } from "../../components/ui";
import { api, type Paged } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { ago, bytes, date, dateTime, delta, duration, hours, num } from "../../lib/format";
import { useI18n } from "../../lib/i18n";
import {
  LogModal, Pipeline, RollbackDialog, SigStatus, StatusPill, TypePill, useRetry, type ImportDetail, type ImportRow, type Stage,
} from "./shared";
import "../software/software.css";
import "./bundles.css";

interface Summary {
  latest: ImportRow | null; pending: number; failed_30d: number; failed_prev_30d: number; records_imported_30d: number;
  intelligence: { latest_sequence: number | null; bundle_created_at: string | null; imported_at: string | null; age_hours: number | null;
    threshold_hours: number; stale: boolean; completeness: string; bundles_imported: number };
  rollback_points: number; imported_deltas: number; intake_dir: string; watching_intake: boolean; intake_scan_seconds: number;
}
interface PipelineData { import: null | { id: number; file_name: string; status: string; progress: number | null }; stages: Stage[] }
export interface Completeness {
  state: string; unresolved_missing_sequences: number;
  providers: { provider: string; state: string; baseline: boolean; high_water: string | null; degraded: boolean;
    gaps: { from: string | null; to: string; after_sequence: number | null; before_sequence: number | null }[] }[];
  missing_sequences: { producer_id: string; missing: number[]; missing_count: number; recovered_by_recovery_bundle: number[] }[];
}
interface Trust { path: string; error?: string; imported_with_revoked_keys?: string[];
  keys: { key_id: string; status: string; fingerprint: string; not_before: string | null; not_after: string | null;
    revoked_at: string | null; comment: string | null; bundles_signed: number; refused: boolean }[] }
interface Source { provider: string; coverage: string | null; dataset_version: string | null; to_state: unknown;
  last_bundle_id: string | null; bundle_created_at: string | null; updated_at: string | null; producer_id: string | null }

const RUNNING = ["queued", "running"];

/** Provider state marker: a timestamp string or a provider-specific object (e.g. KEV catalogue version). */
function stateText(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "string") return /^\d{4}-\d{2}-\d{2}T/.test(v) ? dateTime(v) : v;
  if (typeof v === "object") return Object.values(v as Record<string, unknown>).map((x) => (typeof x === "string" && /^\d{4}-\d{2}-\d{2}T/.test(x) ? dateTime(x) : String(x))).join(" · ");
  return String(v);
}

export default function BundlesPage() {
  const { t } = useI18n();
  const { can } = useAuth();
  const toast = useToast();
  const qc = useQueryClient();
  const [sp, setSp] = useSearchParams();
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState("");
  const [upload, setUpload] = useState(false);
  const summary = useQuery({ queryKey: ["bundles", "summary"], queryFn: () => api.get<Summary>("/bundles/summary") });
  const pipe = useQuery({ queryKey: ["bundles", "pipeline"], queryFn: () => api.get<PipelineData>("/bundles/pipeline"),
    refetchInterval: (q) => (RUNNING.includes(q.state.data?.import?.status || "") ? 2500 : 30_000) });
  const running = RUNNING.includes(pipe.data?.import?.status || "");
  const params = { page, page_size: 10, status: status || undefined };
  const list = useQuery({ queryKey: ["bundles", "imports", params], placeholderData: keepPreviousData,
    queryFn: () => api.get<Paged<ImportRow>>("/bundles/imports", params), refetchInterval: running ? 3000 : false });
  const selected = sp.get("sel") ? Number(sp.get("sel")) : list.data?.items[0]?.id ?? null;
  const select = (id: number) => setSp((p) => { const n = new URLSearchParams(p); n.set("sel", String(id)); return n; }, { replace: true });
  const scan = useMutation({ mutationFn: () => api.post<{ job_id: number }>("/bundles/scan"),
    onSuccess: (r) => { toast(t("bun.scan_queued", { job: r.job_id, dir: summary.data?.intake_dir || "" })); setTimeout(() => qc.invalidateQueries({ queryKey: ["bundles"] }), 2500); },
    onError: (e) => toast(errorText(e), "error") });
  const s = summary.data;

  return (
    <div className="x-ltr">
      <PageHead title={t("bun.title")} subtitle={t("bun.subtitle")} meta={<>
        <div><div>{t("app.all_times_local")}</div>
          {s && <div title={s.intake_dir}>{t("bun.intake")}: <span className="mono">{s.intake_dir}</span></div>}</div>
        {can("bundles.import") && <>
          <button className="btn" disabled={scan.isPending} onClick={() => scan.mutate()} title={s?.intake_dir}>
            <Icon name="refresh" />{t("bun.scan")}</button>
          <button className="btn primary" onClick={() => setUpload(true)}><Icon name="upload" />{t("bun.import")}</button>
        </>}
      </>} />
      <Q q={summary} rows={2}>{(d) => {
        const l = d.latest;
        const intel = d.intelligence;
        return (
          <div className="kpis">
            <Kpi icon="database" tone={l?.status === "completed" ? "low" : l && ["failed", "rejected"].includes(l.status) ? "critical" : "blue"}
              label={t("bun.kpi.latest")} value={l ? <StatusPill status={l.status} sm={false} /> : "—"}
              note={l ? <>{t("bun.kpi.latest_note", { n: num(l.records_total) })}<br />{dateTime(l.finished_at || l.queued_at)}</> : t("bun.no_imports")} />
            <Kpi icon="hourglass" tone="high" label={t("bun.kpi.pending")} value={num(d.pending)}
              note={d.pending ? t("bun.kpi.pending_note") : t("bun.kpi.pending_none")} />
            <Kpi icon="list" tone="blue" label={t("bun.kpi.records")} value={num(d.records_imported_30d)} note={t("common.last_n_days", { n: 30 })} />
            <Kpi icon="clock" tone={intel.stale ? "high" : "low"} label={t("bun.kpi.age")} value={hours(intel.age_hours)}
              note={<><span className={`dot ${intel.stale ? "degraded" : intel.completeness === "complete" ? "ok" : "degraded"}`} />{" "}
                {intel.stale ? t("bun.kpi.stale", { h: intel.threshold_hours }) : intel.completeness === "complete" ? t("bun.kpi.fresh") : t("app.degraded")}
                <br />{t("bun.kpi.created", { at: dateTime(intel.bundle_created_at) })}</>} />
            <Kpi icon="alert" tone="critical" label={t("bun.kpi.failed")} value={num(d.failed_30d)} delta={d.failed_prev_30d ? delta(d.failed_30d, d.failed_prev_30d) : null}
              note={t("bun.kpi.failed_note", { n: num(d.failed_prev_30d) })} />
            <Kpi icon="rollback" tone="purple" label={t("bun.kpi.rollback")} value={d.rollback_points ? t("bun.kpi.available") : t("bun.kpi.none")}
              note={t("bun.kpi.rollback_note", { n: num(d.imported_deltas) })} />
          </div>
        );
      }}</Q>


      <Card className="mb" icon="settings" title={t("bun.pipeline")} subtitle={pipe.data?.import ? <>
        {t("bun.pipeline_for")} <Link to={`/bundles/imports/${pipe.data.import.id}`} className="mono">{pipe.data.import.file_name}</Link>{" "}
        <StatusPill status={pipe.data.import.status} /></> : t("bun.pipeline_sub")}
        actions={running && pipe.data?.import?.progress !== null && <span className="small muted">{Math.round((pipe.data?.import?.progress || 0) * 100)}%</span>}>
        <Q q={pipe} rows={2}>{(p) => p.import ? <Pipeline stages={p.stages} /> : <div className="empty">{t("bun.no_imports")}</div>}</Q>
      </Card>

      <div className="grid bun-main mb">
        <Card bodyClass="" icon="bundle_imports" title={t("bun.history")} subtitle={t("bun.history_sub")} actions={
          <select className="select" style={{ width: 160 }} value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
            <option value="">{t("common.status")}: {t("common.all")}</option>
            {["completed", "running", "queued", "failed", "rejected", "duplicate", "rolled_back"].map((x) => <option key={x} value={x}>{t(`bun.status.${x}` as never)}</option>)}
          </select>}>
          {list.isError && <div className="error-box">{errorText(list.error)}</div>}
          <DataTable rows={list.data?.items} loading={list.isLoading} rowKey={(r) => r.id} selected={selected} onRowClick={(r) => select(r.id)}
            empty={t("bun.no_imports")} columns={[
              { key: "file", header: t("bun.col.file"), render: (r) => <div><Link to={`/bundles/imports/${r.id}`} className="mono small bun-file" title={r.file_name}
                onClick={(e) => e.stopPropagation()}>{r.file_name}</Link><div className="sub">{t("bun.kv.import_id")} #{r.id}</div></div> },
              { key: "type", header: t("common.type"), render: (r) => <div><TypePill type={r.bundle_type} recovery={r.is_recovery} />
                <div className="sub">{r.sequence !== null ? `${t("bun.col.seq")} #${r.sequence}` : ""}</div></div> },
              { key: "src", header: t("bun.col.source_date"), render: (r) => <span className="nowrap">{date(r.source_created_at)}</span> },
              { key: "size", header: t("bun.col.size"), num: true, render: (r) => <span className="nowrap" dir="ltr">{bytes(r.size)}</span> },
              { key: "rec", header: t("bun.col.records"), num: true, render: (r) => num(r.records_total) },
              { key: "sig", header: t("common.signature"), render: (r) => <SigStatus value={r.signature} /> },
              { key: "res", header: t("bun.col.result"), render: (r) => <span className="row" style={{ gap: 4 }}><StatusPill status={r.status} />
                {r.error_code && <span className="tiny mono muted">{r.error_code}</span>}</span> },
              { key: "dur", header: t("bun.col.duration"), num: true, render: (r) => duration(r.duration_seconds) },
              { key: "op", header: t("bun.col.operator"), render: (r) => <span className="small nowrap">{r.operator || "—"}<div className="sub">{r.source ? t(`bun.source.${r.source}` as never) : ""}</div></span> },
            ]} />
          {list.data && <Pager page={page} pages={Math.max(1, list.data.pages)} total={list.data.total} pageSize={10} onPage={setPage} />}
        </Card>
        {selected ? <BundleDetails id={selected} /> : <Card><div className="empty">{t("bun.no_imports")}</div></Card>}
      </div>

      <div className="grid cols-3">
        <CompletenessCard />
        <SourcesCard />
        <TrustCard />
      </div>
      {upload && <UploadModal onClose={() => setUpload(false)} onDone={(id) => { setUpload(false); setPage(1); setStatus(""); select(id); }} />}
    </div>
  );
}

function BundleDetails({ id }: { id: number }) {
  const { t } = useI18n();
  const { can } = useAuth();
  const nav = useNavigate();
  const [log, setLog] = useState(false);
  const [rb, setRb] = useState(false);
  const q = useQuery({ queryKey: ["bundles", "import", id], queryFn: () => api.get<ImportDetail>(`/bundles/imports/${id}`),
    refetchInterval: (x) => (RUNNING.includes(x.state.data?.status || "") ? 3000 : false) });
  const retry = useRetry();
  return (
    <Card className="bun-details" icon="reports" title={t("bun.details")} actions={q.data && <StatusPill status={q.data.status} sm={false} />}>
      <Q q={q} rows={12}>{(d) => (
        <div className="col gap-4">
          <div><div className="strong mono bun-fname">{d.file_name}</div>
            <div className="small muted">{d.finished_at ? t("bun.imported_on", { at: dateTime(d.finished_at), ago: ago(d.finished_at) }) : t("bun.queued_on", { at: dateTime(d.queued_at) })}</div></div>
          <BundleKv d={d} />
          <div className="row wrap bun-actions">
            {d.status === "failed" && can("bundles.import") && <button className="btn" disabled={retry.isPending} onClick={() => retry.mutate(d.id)}><Icon name="refresh" />{t("bun.retry")}</button>}
            {d.rollback?.allowed && can("bundles.rollback") && <button className="btn danger" onClick={() => setRb(true)}><Icon name="rollback" />{t("bun.rollback")}</button>}
            <button className="btn" onClick={() => setLog(true)}><Icon name="list" />{t("bun.view_log")}</button>
            <button className="btn ghost" onClick={() => nav(`/bundles/imports/${d.id}`)}>{t("common.details")}<Icon name="chevron_right" className="flip-rtl" /></button>
          </div>
          {d.rollback && !d.rollback.allowed && <div className="small muted"><Icon name="lock" size={14} /> {t("bun.rollback_refused")}: {d.rollback.reason}</div>}
          {log && <LogModal id={d.id} onClose={() => setLog(false)} />}
          {rb && d.rollback && <RollbackDialog check={d.rollback} onClose={() => setRb(false)} />}
        </div>
      )}</Q>
    </Card>
  );
}

export function BundleKv({ d, full }: { d: ImportDetail; full?: boolean }) {
  const { t } = useI18n();
  const sig = d.signature_detail;
  const providers = Object.entries(d.providers || {});
  return (
    <>
      <Kv items={[
        [t("bun.kv.type"), <TypePill type={d.bundle_type} recovery={d.is_recovery} />],
        [t("bun.col.source_date"), dateTime(d.source_created_at)],
        [t("bun.col.file"), <span className="mono small">{d.file_name}</span>],
        [t("bun.col.size"), d.size !== null ? <>{bytes(d.size)} <span className="muted">({t("bun.bytes", { n: num(d.size) })})</span></> : "—"],
        [t("bun.kv.records"), providers.length ? <div>{num(d.records_total)}<div className="small muted">{providers.map(([k]) =>
          `${k}: ${num(d.records[k])}`).join(" · ")}</div></div> : "—"],
        [t("bun.kv.duration"), d.duration_seconds !== null ? <>{duration(d.duration_seconds)} <span className="muted small">
          ({d.queued_at ? new Date(d.queued_at).toLocaleTimeString("en-GB") : "—"} – {d.finished_at ? new Date(d.finished_at).toLocaleTimeString("en-GB") : "—"})</span></> : "—"],
        [t("bun.col.operator"), <>{d.operator || "—"} {d.source && <span className="muted small">· {t(`bun.source.${d.source}` as never)}</span>}</>],
        [t("bun.kv.import_id"), <span className="mono">#{d.id}</span>],
        [t("bun.kv.bundle_id"), d.bundle_id ? <span className="hash">{d.bundle_id}</span> : "—"],
        [t("bun.col.seq"), d.sequence !== null ? <>{d.sequence}{d.previous_sequence !== null && d.previous_sequence !== undefined
          ? <span className="muted small"> ({t("bun.kv.prev_seq", { n: d.previous_sequence })})</span> : null}</> : "—"],
        ...(full ? [[t("bun.kv.archive_path"), d.archive_path ? <span className="hash">{d.archive_path}</span> : "—"]] as [string, JSX.Element | string][] : []),
      ]} />
      <section>
        <div className="section-title"><Icon name="lock" size={16} />{t("bun.checksum")}</div>
        <Kv items={[[t("common.sha256"), d.sha256 ? <CopyText value={d.sha256} short={!full} /> : "—"]]} />
      </section>
      <section>
        <div className="section-title"><Icon name="key" size={16} />{t("common.signature")}</div>
        {sig ? <Kv items={[
          [t("common.status"), <SigStatus value={sig.status} />],
          [t("bun.key_id"), <span className="mono">{sig.key_id}</span>],
          [t("bun.fingerprint"), <span className="hash">{sig.fingerprint}</span>],
          [t("bun.algorithm"), sig.algorithm],
          [t("bun.key_status"), sig.key_status],
          [t("bun.verified_at"), dateTime(sig.verified_at)],
        ]} /> : <div className="small muted">{d.signature === "invalid" ? t("bun.sig_failed") : t("bun.sig_none")}</div>}
      </section>
      {providers.length > 0 && <section>
        <div className="section-title"><Icon name="database" size={16} />{t("bun.source_versions")}</div>
        <table className="table bun-mini"><thead><tr><th>{t("bun.provider")}</th><th>{t("bun.dataset_version")}</th><th>{t("bun.to_state")}</th>{full && <th>{t("bun.schema")}</th>}</tr></thead>
          <tbody>{providers.map(([k, v]) => <tr key={k}><td className="strong">{k}</td><td className="mono small">{stateText(v.dataset_version)}</td>
            <td className="mono small">{stateText(v.to_state)}</td>{full && <td className="small">{v.schema}</td>}</tr>)}</tbody></table>
      </section>}
      {d.warnings && d.warnings.length > 0 && <div className="callout warn small"><Icon name="alert" />
        <div><b>{t("bun.warnings")}</b><ul className="bun-rb-list">{d.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul></div></div>}
      {(d.error_code || d.error_message) && <div className="callout danger small"><Icon name="x_circle" />
        <div><b>{d.error_code || t("app.error")}</b> {d.error_message}
          {d.error_hint && <div className="mt-2"><b>{t("bun.hint")}:</b> {d.error_hint}</div>}</div></div>}
      {d.notes && <div><div className="section-title">{t("common.notes")}</div><div className="bun-notes">{d.notes}</div></div>}
    </>
  );
}

export function CompletenessCard() {
  const { t } = useI18n();
  const q = useQuery({ queryKey: ["bundles", "completeness"], queryFn: () => api.get<Completeness>("/bundles/completeness") });
  return (
    <Card icon="health" title={t("bun.completeness")} subtitle={t("bun.completeness_sub")}
      actions={q.data && <Pill tone={q.data.state === "complete" ? "ok" : "warn"}>{t(q.data.state === "complete" ? "bun.complete" : "bun.degraded")}</Pill>}>
      <Q q={q}>{(c) => (
        <div className="col">
          {c.providers.map((p) => (
            <div key={p.provider} className="list-row" style={{ alignItems: "flex-start" }}>
              <span className={`dot ${p.degraded ? "degraded" : "ok"}`} style={{ marginTop: 6 }} />
              <div className="grow">
                <div className="row between"><b>{p.provider}</b><span className="small muted">{p.baseline ? t("bun.has_baseline") : t("bun.no_baseline")}</span></div>
                <div className="small muted">{t("bun.covered_to", { at: dateTime(p.high_water) })}</div>
                {p.gaps.map((g, i) => <div key={i} className="small bun-gap"><Icon name="alert" size={14} />
                  {t("bun.gap", { from: g.from ? dateTime(g.from) : t("bun.beginning"), to: dateTime(g.to) })}
                  {(g.after_sequence !== null || g.before_sequence !== null) && <span className="muted"> · {t("bun.gap_seq", { a: g.after_sequence ?? "—", b: g.before_sequence ?? "—" })}</span>}</div>)}
                {p.state === "no_data" && <div className="small muted">{t("bun.no_data")}</div>}
              </div>
            </div>
          ))}
          {c.missing_sequences.map((m) => (
            <div key={m.producer_id} className={`callout ${m.missing.every((x) => m.recovered_by_recovery_bundle.includes(x)) ? "info" : "warn"} small`}>
              <Icon name="list" />
              <div><b>{t("bun.missing_seq", { n: m.missing_count, p: m.producer_id })}</b>
                <div className="mono">{m.missing.join(", ")}</div>
                <div>{m.recovered_by_recovery_bundle.length ? t("bun.recovered", { s: m.recovered_by_recovery_bundle.join(", ") }) : t("bun.not_recovered")}</div></div>
            </div>
          ))}
          {c.state === "complete" && c.missing_sequences.length === 0 && <div className="callout ok small"><Icon name="check_circle" />{t("bun.complete_note")}</div>}
        </div>
      )}</Q>
    </Card>
  );
}

function SourcesCard() {
  const { t } = useI18n();
  const q = useQuery({ queryKey: ["bundles", "sources"], queryFn: () => api.get<Source[]>("/bundles/sources") });
  return (
    <Card icon="database" title={t("bun.sources")} subtitle={t("bun.sources_sub")}>
      <Q q={q}>{(rows) => rows.length === 0 ? <div className="muted small">{t("bun.no_data")}</div> : (
        <div className="col" style={{ gap: 0 }}>{rows.map((r) => (
          <div key={r.provider} className="list-row" style={{ alignItems: "flex-start" }}>
            <div className="grow">
              <div className="row between"><b>{r.provider}</b>{r.coverage && <Pill tone={r.coverage === "incremental" ? "info" : "grey"} sm>{r.coverage}</Pill>}</div>
              <Kv items={[[t("bun.dataset_version"), <span className="mono small">{stateText(r.dataset_version)}</span>],
                [t("bun.to_state"), <span className="small">{stateText(r.to_state)}</span>],
                [t("common.updated"), <span className="small">{dateTime(r.updated_at)} ({ago(r.updated_at)})</span>]]} />
            </div>
          </div>))}</div>)}</Q>
    </Card>
  );
}

function TrustCard() {
  const { t } = useI18n();
  const q = useQuery({ queryKey: ["bundles", "trust"], queryFn: () => api.get<Trust>("/bundles/trust") });
  return (
    <Card icon="key" title={t("bun.trust")} subtitle={q.data ? <span className="hash ellipsis" style={{ display: "block", maxWidth: 320 }} title={q.data.path}>{q.data.path}</span> : t("bun.trust_sub")}>
      <Q q={q}>{(tr) => (
        <div className="col">
          {tr.error && <div className="callout danger small"><Icon name="alert" />{tr.error}</div>}
          {(tr.imported_with_revoked_keys?.length ?? 0) > 0 && <div className="callout danger small"><Icon name="alert" />
            {t("bun.revoked_used", { k: tr.imported_with_revoked_keys!.join(", ") })}</div>}
          {tr.keys.map((k) => (
            <div key={k.key_id} className="list-row" style={{ alignItems: "flex-start" }}>
              <Icon name="key" />
              <div className="grow" style={{ minWidth: 0 }}>
                <div className="row wrap" style={{ gap: 6 }}><b className="mono">{k.key_id}</b>
                  <Pill tone={k.status === "revoked" ? "bad" : k.status === "active" ? "ok" : "grey"} sm>{k.status}</Pill>
                  {k.refused && <Pill tone="bad" sm>{t("bun.refused")}</Pill>}</div>
                <div className="hash muted">{k.fingerprint}</div>
                <div className="tiny muted">{t("bun.key_valid", { from: date(k.not_before), to: date(k.not_after) })} · {t("bun.signed_n", { n: k.bundles_signed })}</div>
              </div>
            </div>
          ))}
        </div>
      )}</Q>
    </Card>
  );
}

function UploadModal({ onClose, onDone }: { onClose: () => void; onDone: (id: number) => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const ref = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const m = useMutation({
    mutationFn: (f: File) => { const fd = new FormData(); fd.append("file", f); return api.upload<{ import_id: number; job_id: number }>("/bundles/upload", fd); },
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ["bundles"] }); toast(t("bun.uploaded", { id: r.import_id })); onDone(r.import_id); },
  });
  const bad = file && !file.name.toLowerCase().endsWith(".7z");
  return (
    <Modal title={t("bun.import")} icon="upload" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose} disabled={m.isPending}>{t("common.cancel")}</button>
      <button className="btn primary" disabled={!file || !!bad || m.isPending} onClick={() => file && m.mutate(file)}>
        <Icon name="upload" />{m.isPending ? t("bun.uploading") : t("bun.upload")}</button></>}>
      <div className="col gap-4">
        <div className="small muted">{t("bun.upload_help")}</div>
        <label className="bun-drop" onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); setFile(e.dataTransfer.files[0] || null); }}>
          <Icon name="package" size={32} />
          <b>{file ? file.name : t("bun.choose")}</b>
          <span className="small muted">{file ? bytes(file.size) : t("bun.only_7z")}</span>
          <input ref={ref} type="file" accept=".7z" hidden onChange={(e) => setFile(e.target.files?.[0] || null)} />
        </label>
        {bad && <div className="callout danger small"><Icon name="alert" />{t("bun.only_7z")}</div>}
        {m.isPending && <div className="col"><div className="progress"><i className="bun-indeterminate" /></div><span className="small muted">{t("bun.uploading_note")}</span></div>}
        {m.isError && <div className="callout danger small"><Icon name="x_circle" /><div><b>{t("bun.upload_failed")}</b> {errorText(m.error)}</div></div>}
      </div>
    </Modal>
  );
}
