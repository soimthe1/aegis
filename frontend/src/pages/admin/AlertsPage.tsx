import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Band, Card, Confirm, PageHead, Pager, Q, Tabs, errorText, useToast } from "../../components/ui";
import type { Key } from "../../i18n";
import { api, type Paged } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { ago, dateTime, num } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { useInval } from "./common";
import "./admin.css";

interface Alert { id: number; kind: string; severity: string; title: string; body: string | null; entity_type: string | null; entity_id: string | null;
  created_at: string; acknowledged_by: string | null; acknowledged_at: string | null; delivery: Record<string, unknown> | null }

function entityLink(a: Alert): string | null {
  if (!a.entity_type || !a.entity_id) return a.entity_type === "coverage" ? "/bundles" : null;
  const id = encodeURIComponent(a.entity_id);
  return ({ vulnerability: `/vulnerabilities/${id}`, bundle_import: `/bundles/imports/${id}`, exception: `/remediation/exceptions/${id}`,
    remediation_task: `/remediation/tasks/${id}`, exposure: `/exposures/${id}`, coverage: "/bundles" } as Record<string, string>)[a.entity_type] ?? null;
}

export default function AlertsPage() {
  const t = useT();
  const toast = useToast();
  const inval = useInval();
  const { can } = useAuth();
  const [tab, setTab] = useState<"open" | "all">("open");
  const [page, setPage] = useState(1);
  const [ackAll, setAckAll] = useState(false);
  useEffect(() => setPage(1), [tab]);
  const q = useQuery({ queryKey: ["alerts", tab, page], placeholderData: (p) => p, refetchInterval: 30_000,
    queryFn: () => api.get<Paged<Alert> & { unacknowledged: number }>("/admin/alerts", { unacknowledged: tab === "open" || undefined, page, page_size: 25 }) });
  const done = () => inval("alerts", "alerts-count");
  const ack = useMutation({ mutationFn: (id: number) => api.post(`/admin/alerts/${id}/ack`), onSuccess: done, onError: (e) => toast(errorText(e), "error") });
  const all = useMutation({ mutationFn: () => api.post<{ acknowledged: number }>("/admin/alerts/ack-all"),
    onSuccess: (r) => { setAckAll(false); toast(t("alr.acked_n", { n: r.acknowledged })); done(); }, onError: (e) => toast(errorText(e), "error") });
  const unack = q.data?.unacknowledged ?? 0;
  return (
    <>
      <PageHead title={t("alr.title")} subtitle={t("alr.subtitle")} meta={<>
        {can("admin.view") && <Link to="/admin#adm-alerts" className="btn"><Icon name="settings" />{t("alr.rules")}</Link>}
        <button className="btn primary" disabled={!unack || all.isPending} onClick={() => setAckAll(true)}><Icon name="check" />{t("alr.ack_all")}</button></>} />
      <Card bodyClass="">
        <Tabs value={tab} onChange={setTab} tabs={[{ key: "open", label: t("alr.unacked"), count: unack, icon: "bell" }, { key: "all", label: t("alr.all"), icon: "list" }]} />
        <Q q={q} rows={8}>{(d) => (<>
          {d.items.length === 0 && <div className="empty"><b>{tab === "open" ? t("alr.none_open") : t("alr.none")}</b></div>}
          {d.items.map((a) => {
            const to = entityLink(a);
            return (
              <div key={a.id} className={`al-row ${a.acknowledged_at ? "acked" : ""}`}>
                <span className={`bar ${a.severity}`} />
                <div style={{ minWidth: 0 }}>
                  <div className="row wrap" style={{ gap: 8 }}><Band value={a.severity} sm /><b dir="auto">{a.title}</b>
                    <span className="tag" style={{ padding: "0 6px", fontSize: 11 }}>{tr(t, `alr.k.${a.kind}`, a.kind)}</span></div>
                  {a.body && <div className="small" dir="auto" style={{ marginTop: 4, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{a.body}</div>}
                  <div className="tiny muted" style={{ marginTop: 4 }}>
                    {to && <><Link to={to}><Icon name="external" size={12} /> {tr(t, `alr.e.${a.entity_type}`, a.entity_type || "")} {a.entity_id && <span className="mono">{a.entity_id}</span>}</Link> · </>}
                    {a.delivery && Object.keys(a.delivery).length > 0 && <span>{t("alr.delivered", { ch: Object.keys(a.delivery).map((c) => tr(t, `adm.ch.${c}`, c)).join(", ") })}</span>}
                  </div>
                </div>
                <div className="al-side">
                  <span title={dateTime(a.created_at)}>{ago(a.created_at)}</span>
                  <span className="tiny">{dateTime(a.created_at)}</span>
                  {a.acknowledged_at ? <span className="tiny"><Icon name="check_circle" size={12} /> {t("alr.acked_by", { u: a.acknowledged_by || "—", at: dateTime(a.acknowledged_at) })}</span>
                    : <button className="btn sm" disabled={ack.isPending} onClick={() => ack.mutate(a.id)}>{t("alr.ack")}</button>}
                </div>
              </div>
            );
          })}
          {d.total > 0 && <Pager page={page} pages={d.pages} total={d.total} pageSize={25} onPage={setPage} />}
        </>)}</Q>
      </Card>
      {ackAll && <Confirm title={t("alr.ack_all")} message={t("alr.ack_all_q", { n: num(unack) })} busy={all.isPending} onClose={() => setAckAll(false)}
        onConfirm={() => all.mutate()} />}
    </>
  );
}

function tr(t: ReturnType<typeof useT>, k: string, fallback: string) {
  const v = t(k as Key);
  return v === k ? fallback : v;
}
