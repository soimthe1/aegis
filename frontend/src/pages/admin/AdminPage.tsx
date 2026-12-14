import { useMutation, useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Empty, PageHead, Q, errorText, useToast } from "../../components/ui";
import type { Key } from "../../i18n";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { dateTime } from "../../lib/format";
import { useT } from "../../lib/i18n";
import { RolesCard, type Roles } from "./Access";
import { Section } from "./common";
import { InventoryCard, ServiceAccountsCard } from "./Integrations";
import { AuditCard, JobsCard, ReconciliationCard } from "./Ops";
import { AlertRulesCard, RetentionCard, SystemInfoCard, TagsCard, TrustCard } from "./Policies";
import { RiskModelCard } from "./RiskModel";
import "./admin.css";

export default function AdminPage() {
  const t = useT();
  const toast = useToast();
  const { can } = useAuth();
  const roles = useQuery({ queryKey: ["adm-roles"], queryFn: () => api.get<Roles>("/admin/roles"), enabled: can("admin.view") });
  const exp = useMutation({
    mutationFn: () => api.get<Record<string, unknown>>("/admin/config/export"),
    onSuccess: (data) => {
      const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `aegis-config-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    },
    onError: (e) => toast(errorText(e), "error"),
  });
  if (!can("admin.view")) return <><PageHead title={t("adm.title")} /><Empty title={t("app.forbidden")} /></>;
  const sections: [string, Key, boolean][] = [
    ["integrations", "adm.nav.integrations", true], ["access", "adm.nav.access", true], ["risk", "adm.nav.risk", true],
    ["alerts", "adm.nav.alerts", true], ["policies", "adm.nav.policies", true], ["taxonomy", "adm.nav.taxonomy", true],
    ["trust", "adm.nav.trust", can("bundles.view")], ["system", "adm.nav.system", true], ["jobs", "adm.nav.jobs", true],
    ["audit", "adm.nav.audit", can("audit.view")],
  ];
  return (
    <>
      <PageHead title={t("adm.title")} subtitle={t("adm.subtitle")} meta={<>
        <div><div>{dateTime(new Date().toISOString())}</div><div>{t("adm.local_only")}</div></div>
        {can("admin.manage") && <button className="btn" disabled={exp.isPending} onClick={() => exp.mutate()}><Icon name="download" />{t("adm.export_config")}</button>}
      </>} />
      <nav className="adm-nav" aria-label={t("adm.sections")}>
        {sections.filter((s) => s[2]).map(([id, k]) => <a key={id} href={`#adm-${id}`} className="chip" onClick={(e) => {
          e.preventDefault(); document.getElementById(`adm-${id}`)?.scrollIntoView({ behavior: "smooth", block: "start" }); }}>{t(k)}</a>)}
        <Link to="/admin/health" className="chip"><Icon name="health" size={14} />{t("nav.health")}</Link>
      </nav>
      <Q q={roles} rows={8}>{(r) => (
        <div className="col gap-4">
          <Section id="integrations"><div className="grid cols-2 adm-top">
            <InventoryCard />
            {can("users.manage") ? <ServiceAccountsCard permissions={r.permissions} /> : <div />}
          </div></Section>
          <div className="grid cols-2 adm-top">
            <Section id="access"><RolesCard roles={r} /></Section>
            <Section id="risk"><RiskModelCard /></Section>
          </div>
          <div className="grid adm-row3">
            <Section id="alerts"><AlertRulesCard /></Section>
            <Section id="policies"><RetentionCard /></Section>
            <div className="col gap-4">
              <Section id="taxonomy"><TagsCard /></Section>
              <Section id="system"><SystemInfoCard /></Section>
            </div>
          </div>
          {can("bundles.view") && <Section id="trust"><TrustCard /></Section>}
          <div className="grid cols-2 adm-top">
            <Section id="jobs"><JobsCard /></Section>
            <ReconciliationCard />
          </div>
          {can("audit.view") && <Section id="audit"><AuditCard /></Section>}
        </div>
      )}</Q>
    </>
  );
}
