import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Card, Confirm, Kv, PageHead, Q, errorText, useToast } from "../../components/ui";
import type { Key } from "../../i18n";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { date, dateTime, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { Crumb, DaysLeft, DecisionNote, ExcStatus, useInvalidateRem, type Exc } from "./shared";
import "./remediation.css";

type Detail = Exc & { decisions: { action: string; actor: string; note: string | null; at: string }[] };
const EV_TONE: Record<string, string> = { submitted: "", approved: "low", rejected: "critical", revoked: "grey", expired: "high" };

export default function ExceptionDetailPage() {
  const t = useT();
  const toast = useToast();
  const { id } = useParams();
  const { can, me } = useAuth();
  const inval = useInvalidateRem();
  const [act, setAct] = useState<"approve" | "reject" | "revoke" | null>(null);
  const q = useQuery({ queryKey: ["rem-exception", id], queryFn: () => api.get<Detail>(`/remediation/exceptions/${id}`) });
  const m = useMutation({
    mutationFn: (note: string) => act === "revoke" ? api.post(`/remediation/exceptions/${id}/revoke`, { note: note || null })
      : api.post(`/remediation/exceptions/${id}/decision`, { approve: act === "approve", note: note || null }),
    onSuccess: () => { toast(t("common.saved")); setAct(null); inval(); q.refetch(); },
    onError: (e) => toast(errorText(e), "error"),
  });
  return (
    <Q q={q} rows={8}>{(e) => {
      const approver = can("exceptions.approve");
      const own = e.requested_by === me.username;
      const otherAssignee = !!e.approver && e.approver !== me.username;
      const canDecide = approver && e.status === "requested" && !own && !otherAssignee;
      const canRevoke = approver && ["requested", "approved"].includes(e.status);
      return (
        <>
          <PageHead crumb={<Crumb to="/remediation?tab=exceptions" label={t("rem.title")} />}
            title={<span>{t("rem.exception_n", { id: e.id })} · <span className="mono">{e.cve_id}</span></span>}
            subtitle={<span className="row" style={{ gap: 8 }}><ExcStatus e={e} /><span>{e.product} {e.version}</span></span>}
            meta={<>
              {canRevoke && <button className="btn danger" onClick={() => setAct("revoke")}>{t("rem.revoke")}</button>}
            </>} />
          <div className="grid cols-main-side">
            <div className="col gap-4">
              <Card title={t("rem.scope")} icon="target">
                <div className="rem-stat">
                  <div><span>{t("common.product")}</span><b style={{ fontSize: 15 }}>{e.product} {e.version}</b></div>
                  <div><span>{t("rem.asset_scope")}</span><b>{e.asset_scope ? num(e.asset_scope.length) : num(e.assets)}</b>
                    <span>{e.asset_scope ? t("rem.listed_assets") : t("rem.scope_all_short")}</span></div>
                  <div><span>{t("rem.expires")}</span><b style={{ fontSize: 15 }}>{date(e.expires_at)}</b></div>
                  <div><span>{t("rem.days_left")}</span><b><DaysLeft e={e} /></b></div>
                </div>
                <div className="mt-3"><Link to={`/exposures/${e.exposure_id}`}><Icon name="external" size={14} /> {t("rem.open_exposure")}</Link></div>
              </Card>
              <Card title={t("rem.justification")} icon="edit"><div className="rem-text">{e.justification}</div></Card>
              <Card title={t("rem.controls")} icon="shield">
                {e.compensating_controls ? <div className="rem-text">{e.compensating_controls}</div> : <div className="muted">{t("rem.no_controls")}</div>}
              </Card>
            </div>
            <div className="col gap-4">
              {e.status === "requested" && (
                <Card title={t("rem.decision")} icon="users">
                  {canDecide ? (
                    <div className="col">
                      <button className="action-tile approve" onClick={() => setAct("approve")}><Icon name="check_circle" />
                        <span><b>{t("rem.approve")}</b><span>{t("rem.approve_hint")}</span></span></button>
                      <button className="action-tile reject" onClick={() => setAct("reject")}><Icon name="x_circle" />
                        <span><b>{t("rem.reject")}</b><span>{t("rem.reject_hint")}</span></span></button>
                    </div>
                  ) : <div className="callout info small"><Icon name="info" />
                    <div>{!approver ? t("rem.approvals_readonly") : own ? t("rem.own_request") : t("rem.assigned_to", { u: e.approver || "" })}</div></div>}
                </Card>
              )}
              <Card title={t("common.details")} icon="info">
                <Kv items={[
                  [t("rem.requested_by"), e.requested_by],
                  [t("rem.requested_at"), dateTime(e.created_at)],
                  [t("rem.approver"), e.approver || t("rem.any_approver")],
                  [t("rem.decided_by"), e.decided_by],
                  [t("rem.decided_at"), e.decided_at ? dateTime(e.decided_at) : null],
                  [t("rem.decision_note"), e.decision_note],
                ]} />
              </Card>
              <Card title={t("rem.decisions")} icon="clock">
                <div className="timeline">
                  {e.decisions.map((d, i) => (
                    <div key={i} className={`ev ${EV_TONE[d.action] ?? ""}`}>
                      <div className="small"><b>{t(`rem.dec.${d.action}` as Key)}</b> <span className="muted">· {d.actor} · {dateTime(d.at)}</span></div>
                      {d.note && <div className="small" style={{ whiteSpace: "pre-wrap" }}>{d.note}</div>}
                    </div>
                  ))}
                </div>
              </Card>
            </div>
          </div>
          {act && <Confirm title={t(`rem.${act}_title` as Key)} danger={act !== "approve"} requireReason={act !== "approve"} busy={m.isPending}
            confirmLabel={t(`rem.${act}` as Key)} message={act === "revoke" ? <div className="small">{t("rem.revoke_hint")}</div>
              : <DecisionNote e={e} approve={act === "approve"} />} onClose={() => setAct(null)} onConfirm={(note) => m.mutate(note)} />}
        </>
      );
    }}</Q>
  );
}
