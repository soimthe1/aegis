// Types and small renderers shared by the bundle list and the import detail page.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Icon } from "../../components/Icon";
import { Confirm, Modal, Pill, Q, errorText, useToast } from "../../components/ui";
import type { Key } from "../../i18n";
import { api } from "../../lib/api";
import { dateTime, num } from "../../lib/format";
import { useI18n } from "../../lib/i18n";

export interface ImportRow {
  id: number; file_name: string; status: string; stage: string | null; progress: number | null; bundle_id: string | null;
  bundle_type: string | null; is_recovery: boolean | null; sequence: number | null; source_created_at: string | null;
  size: number | null; records: Record<string, number | null>; records_total: number | null; signature: string | null;
  duration_seconds: number | null; operator: string | null; source: string | null; sha256: string | null;
  error_code: string | null; queued_at: string | null; finished_at: string | null; bundle_status: string | null;
}
export interface Stage { stage: string; status: string; started_at: string | null; finished_at: string | null; records: number | null;
  detail?: Record<string, unknown> | null }
export interface RollbackCheck { allowed: boolean; reason?: string; bundle_id?: string; sequence?: number;
  restore_previous_revision?: number; remove_new_cves?: number; remove_sample?: string[]; kev_changes?: number; epss?: string;
  import_ids?: number[] }
export interface ImportDetail extends ImportRow {
  manifest: Record<string, unknown>; signature_detail: null | { key_id: string; key_status: string; fingerprint: string;
    algorithm: string; status: string; verified_at: string };
  warnings: string[] | null; stats: Record<string, unknown> | null; gap_report: Record<string, unknown> | null;
  error_message: string | null; error_hint: string | null; archive_path: string | null; notes: string | null;
  providers: Record<string, { dataset_version: string | null; from_state: string | null; to_state: unknown;
    record_counts: Record<string, number> | null; schema: string }>;
  producer: unknown; previous_sequence: number | null; recovery: unknown; segment: unknown;
  stages: Stage[];
  errors: { id: number; stage: string | null; code: string; message: string; file: string | null; line: number | null;
    detail: unknown; at: string }[];
  files: { path: string; provider: string | null; sha256: string; size: number | null; records: number | null; status: string;
    staged_records: number | null }[];
  job: null | { id: number; status: string; attempts: number; max_attempts: number; last_error: string | null };
  rollback: RollbackCheck | null;
}

export const STAGES = ["received", "verified", "extracted", "staged", "merged", "matched", "risk_calculated", "completed"];
const STAGE_ICON: Record<string, string> = { received: "download", verified: "shield", extracted: "package", staged: "database",
  merged: "list", matched: "mapping_review", risk_calculated: "target", completed: "flag" };
const STATUS_TONE: Record<string, string> = { completed: "ok", running: "info", queued: "grey", failed: "bad", rejected: "bad",
  duplicate: "grey", rolled_back: "purple", partial: "warn" };

export function StatusPill({ status, sm = true }: { status: string; sm?: boolean }) {
  const { t } = useI18n();
  return <Pill tone={STATUS_TONE[status] || "grey"} sm={sm}>{t(`bun.status.${STATUS_TONE[status] ? status : "unknown"}` as Key)}</Pill>;
}

export function TypePill({ type, recovery }: { type: string | null; recovery?: boolean | null }) {
  const { t } = useI18n();
  if (!type) return <span className="muted">—</span>;
  return <span className="row" style={{ gap: 4 }}>
    <Pill tone={type === "baseline" ? "purple" : "info"} sm>{t(type === "baseline" ? "bun.type.baseline" : "bun.type.delta")}</Pill>
    {recovery && <Pill tone="warn" sm>{t("bun.type.recovery")}</Pill>}</span>;
}

export function SigStatus({ value }: { value: string | null }) {
  const { t } = useI18n();
  if (!value) return <span className="muted">—</span>;
  const ok = value === "valid";
  return <span className="row nowrap" style={{ gap: 6 }}><span className={`dot ${ok ? "ok" : "down"}`} />{t(ok ? "common.valid" : "common.invalid")}</span>;
}

const elapsed = (a: string | null, b: string | null) => (a && b ? (new Date(b).getTime() - new Date(a).getTime()) / 1000 : null);

export function Pipeline({ stages, compact }: { stages: Stage[]; compact?: boolean }) {
  const { t } = useI18n();
  const by = Object.fromEntries(stages.map((s) => [s.stage, s]));
  return (
    <div className="stepper bun-stepper">
      {STAGES.map((k) => {
        const s = by[k];
        const st = !s ? "pending" : s.status === "done" ? "done" : s.status;
        const secs = s ? elapsed(s.started_at, s.finished_at) : null;
        return (
          <div key={k} className={`step ${st}`}>
            <div className="circle"><Icon name={STAGE_ICON[k]} />
              {st !== "pending" && <span className="mark">{st === "done" ? "✓" : st === "failed" ? "!" : st === "running" ? "…" : "–"}</span>}</div>
            <b>{t(`bun.stage.${k}` as Key)}</b>
            {!compact && <span>{t(`bun.stage.${k}_sub` as Key)}</span>}
            <span className="mono">{s?.finished_at ? new Date(s.finished_at).toLocaleTimeString("en-GB") : s?.started_at ? t("common.running") : "—"}</span>
            {secs !== null && <span className="tiny" dir="ltr">{secs < 1 ? "<1s" : `${secs.toFixed(secs < 10 ? 1 : 0)}s`}{s?.records !== null && s?.records !== undefined ? ` · ${num(s.records)}` : ""}</span>}
          </div>
        );
      })}
    </div>
  );
}

export function LogModal({ id, onClose }: { id: number; onClose: () => void }) {
  const { t } = useI18n();
  return <Modal wide title={t("bun.log_title", { id })} icon="list" onClose={onClose}><ImportLog id={id} /></Modal>;
}

export function ImportLog({ id }: { id: number }) {
  const { t } = useI18n();
  const q = useQuery({ queryKey: ["bundles", "log", id], queryFn: () => api.get<{ at: string; level: string; message: string; detail?: unknown }[]>(`/bundles/imports/${id}/log`) });
  return <Q q={q}>{(rows) => rows.length === 0 ? <div className="empty">{t("bun.log_empty")}</div> : (
    <div className="bun-log">{rows.map((e, i) => (
      <div key={i} className={`bun-log-row ${e.level}`}>
        <span className="mono muted nowrap">{dateTime(e.at)}</span>
        <Pill tone={e.level === "error" ? "bad" : e.level === "audit" ? "purple" : "grey"} sm>{e.level}</Pill>
        <div className="grow"><div>{e.message}</div>
          {e.detail && Object.keys(e.detail as object).length > 0 ? <code className="hash muted">{JSON.stringify(e.detail)}</code> : null}</div>
      </div>))}</div>)}</Q>;
}

/** Rollback confirmation: states exactly what will be reverted (from the API's rollback check). */
export function RollbackDialog({ check, onClose, onDone }: { check: RollbackCheck; onClose: () => void; onDone?: () => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const m = useMutation({
    mutationFn: (reason: string) => api.post<Record<string, unknown>>(`/bundles/${check.bundle_id}/rollback`, { reason }),
    onSuccess: () => { qc.invalidateQueries(); toast(t("bun.rollback_done", { seq: check.sequence ?? "" })); onClose(); onDone?.(); },
    onError: (e) => toast(errorText(e), "error"),
  });
  const items: ReactNode[] = [
    t("bun.rb.restore", { n: num(check.restore_previous_revision) }),
    t("bun.rb.remove", { n: num(check.remove_new_cves) }),
    t("bun.rb.kev", { n: num(check.kev_changes) }),
    t("bun.rb.imports", { ids: (check.import_ids || []).map((x) => `#${x}`).join(", ") || "—" }),
    t("bun.rb.rematch"),
  ];
  return (
    <Confirm danger requireReason busy={m.isPending} onClose={onClose} onConfirm={(r) => m.mutate(r)}
      title={t("bun.rb.title", { seq: check.sequence ?? "", id: check.bundle_id ?? "" })} confirmLabel={t("bun.rollback")}
      message={<div className="col">
        <div>{t("bun.rb.intro")}</div>
        <ul className="bun-rb-list">{items.map((x, i) => <li key={i}>{x}</li>)}</ul>
        {(check.remove_sample?.length ?? 0) > 0 && <div className="chips">{check.remove_sample!.map((c) => <span key={c} className="tag mono">{c}</span>)}</div>}
        <div className="callout warn small"><Icon name="alert" /><div><b>{t("bun.rb.epss_title")}</b> {t("bun.rb.epss")}</div></div>
      </div>} />
  );
}

export function useRetry(onDone?: (id: number) => void) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => api.post<{ import_id: number; job_id: number }>(`/bundles/imports/${id}/retry`),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ["bundles"] }); toast(t("bun.retry_queued", { id: r.import_id })); onDone?.(r.import_id); },
    onError: (e) => toast(errorText(e), "error"),
  });
}
