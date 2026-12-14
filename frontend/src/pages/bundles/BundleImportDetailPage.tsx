import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Card, DataTable, Kv, PageHead, Pill, Q } from "../../components/ui";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { bytes, dateTime, duration, num } from "../../lib/format";
import { useI18n } from "../../lib/i18n";
import { BundleKv } from "./BundlesPage";
import { ImportLog, Pipeline, RollbackDialog, StatusPill, useRetry, type ImportDetail } from "./shared";
import "../software/software.css";
import "./bundles.css";

const elapsed = (a: string | null, b: string | null) => (a && b ? (new Date(b).getTime() - new Date(a).getTime()) / 1000 : null);

export default function BundleImportDetailPage() {
  const { t } = useI18n();
  const { id } = useParams();
  const { can } = useAuth();
  const [rb, setRb] = useState(false);
  const retry = useRetry();
  const q = useQuery({ queryKey: ["bundles", "import", Number(id)], queryFn: () => api.get<ImportDetail>(`/bundles/imports/${id}`),
    refetchInterval: (x) => (["queued", "running"].includes(x.state.data?.status || "") ? 3000 : false) });
  const crumb = <Link to="/bundles" className="crumb"><Icon name="chevron_left" className="flip-rtl" size={14} />{t("bun.title")}</Link>;
  return (
    <Q q={q} rows={12}>{(d) => (
      <div className="x-ltr">
        <PageHead crumb={crumb} title={<span className="row wrap" style={{ gap: 12 }}><span className="mono" style={{ fontSize: 22 }}>{d.file_name}</span>
          <StatusPill status={d.status} sm={false} /></span>}
          subtitle={t("bun.detail_sub", { id: d.id, at: dateTime(d.queued_at) })}
          meta={<>
            {d.status === "failed" && can("bundles.import") && <button className="btn" disabled={retry.isPending} onClick={() => retry.mutate(d.id)}><Icon name="refresh" />{t("bun.retry")}</button>}
            {d.rollback?.allowed && can("bundles.rollback") && <button className="btn danger" onClick={() => setRb(true)}><Icon name="rollback" />{t("bun.rollback")}</button>}
          </>} />
        {(d.error_code || d.error_message) && (
          <div className="callout danger mb"><Icon name="x_circle" />
            <div><b>{d.error_code}</b> {d.error_message}{d.error_hint && <div className="mt-2"><b>{t("bun.hint")}:</b> {d.error_hint}</div>}
              {d.job && <div className="small muted mt-2">{t("bun.job", { id: d.job.id, s: d.job.status, a: d.job.attempts, m: d.job.max_attempts })}{d.job.last_error ? ` · ${d.job.last_error}` : ""}</div>}</div></div>)}
        <Card className="mb" icon="settings" title={t("bun.stages")}>
          <Pipeline stages={d.stages} compact />
          <DataTable rows={d.stages} rowKey={(s) => s.stage} columns={[
            { key: "s", header: t("bun.stage"), render: (s) => <b>{t(`bun.stage.${s.stage}` as never)}</b> },
            { key: "st", header: t("common.status"), render: (s) => <Pill tone={s.status === "done" ? "ok" : s.status === "failed" ? "bad" : s.status === "running" ? "info" : "grey"} sm>{s.status === "done" ? t("common.completed") : s.status === "failed" ? t("common.failed")
              : s.status === "running" ? t("common.running") : s.status}</Pill> },
            { key: "a", header: t("bun.started"), render: (s) => dateTime(s.started_at) },
            { key: "b", header: t("bun.finished"), render: (s) => dateTime(s.finished_at) },
            { key: "d", header: t("bun.col.duration"), num: true, render: (s) => duration(elapsed(s.started_at, s.finished_at)) },
            { key: "r", header: t("bun.col.records"), num: true, render: (s) => num(s.records) },
            { key: "x", header: t("common.details"), render: (s) => s.detail && Object.keys(s.detail).length
              ? <code className="hash muted bun-detail" title={JSON.stringify(s.detail)}>{JSON.stringify(s.detail)}</code> : "—" },
          ]} />
        </Card>
        <div className="grid cols-main-side mb">
          <div className="col gap-4">
            <Card icon="package" title={t("bun.files")} subtitle={t("bun.files_sub")} bodyClass="">
              <DataTable rows={d.files} rowKey={(f) => f.path} empty={t("bun.no_files")} columns={[
                { key: "p", header: t("bun.path"), render: (f) => <span className="mono small">{f.path}</span> },
                { key: "pr", header: t("bun.provider"), render: (f) => f.provider || "—" },
                { key: "h", header: t("common.sha256"), render: (f) => <span className="hash ellipsis bun-sha" title={f.sha256}>{f.sha256}</span> },
                { key: "sz", header: t("bun.col.size"), num: true, render: (f) => <span className="nowrap">{bytes(f.size)}</span> },
                { key: "r", header: t("bun.col.records"), num: true, render: (f) => num(f.records) },
                { key: "sr", header: t("bun.staged"), num: true, render: (f) => num(f.staged_records) },
                { key: "st", header: t("common.status"), render: (f) => <Pill tone={f.status === "merged" || f.status === "staged" ? "ok" : f.status === "skipped" ? "grey" : "info"} sm>{f.status}</Pill> },
              ]} />
            </Card>
            {d.errors.length > 0 && (
              <Card icon="alert" title={t("bun.errors")} bodyClass="">
                <DataTable rows={d.errors} rowKey={(e) => e.id} columns={[
                  { key: "c", header: t("bun.code"), render: (e) => <b className="mono">{e.code}</b> },
                  { key: "s", header: t("bun.stage"), render: (e) => e.stage || "—" },
                  { key: "m", header: t("bun.message"), render: (e) => <div>{e.message}{e.file && <div className="sub mono">{e.file}{e.line ? `:${e.line}` : ""}</div>}</div> },
                  { key: "a", header: t("bun.at"), render: (e) => dateTime(e.at) },
                ]} />
              </Card>)}
            <Card icon="list" title={t("bun.log")} subtitle={t("bun.log_sub")}><ImportLog id={d.id} /></Card>
            <Card icon="reports" title={t("bun.manifest")} subtitle={t("bun.manifest_sub")}>
              {Object.keys(d.manifest || {}).length ? <pre className="code">{JSON.stringify(d.manifest, null, 2)}</pre> : <div className="muted small">—</div>}
            </Card>
          </div>
          <div className="col gap-4">
            <Card icon="reports" title={t("bun.details")}><div className="col gap-4"><BundleKv d={d} full /></div></Card>
            <Card icon="health" title={t("bun.gap_report")} subtitle={t("bun.gap_report_sub")}>
              {d.gap_report && Object.keys(d.gap_report).length ? <pre className="code">{JSON.stringify(d.gap_report, null, 2)}</pre>
                : <div className="muted small">{t("bun.no_gap_report")}</div>}
            </Card>
            <Card icon="rollback" title={t("bun.rollback_check")}>
              {!d.rollback ? <div className="muted small">{t("bun.rollback_na")}</div> : d.rollback.allowed ? (
                <Kv items={[
                  [t("bun.rb.k_restore"), num(d.rollback.restore_previous_revision)],
                  [t("bun.rb.k_remove"), num(d.rollback.remove_new_cves)],
                  [t("bun.rb.k_kev"), num(d.rollback.kev_changes)],
                  ["EPSS", t("bun.rb.epss_short")],
                ]} />) : <div className="small"><Icon name="lock" size={14} /> {d.rollback.reason}</div>}
            </Card>
            {d.stats && Object.keys(d.stats).length > 0 && (
              <Card icon="database" title={t("bun.stats")}><pre className="code">{JSON.stringify(d.stats, null, 2)}</pre></Card>)}
          </div>
        </div>
        {rb && d.rollback && <RollbackDialog check={d.rollback} onClose={() => setRb(false)} />}
      </div>
    )}</Q>
  );
}
