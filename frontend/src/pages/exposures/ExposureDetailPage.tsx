import { Link, useParams } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Band, Card, Q } from "../../components/ui";
import { useT } from "../../lib/i18n";
import {
  AssetSplit, EventsTimeline, EvidenceView, ExceptionsList, ExposureActions, ExposureAssetsCard, ExposureOverview, MatchMarker,
  RiskTable, ScoreChips, TasksList, toRef, useExposure,
} from "./parts";

export default function ExposureDetailPage() {
  const t = useT();
  const id = Number(useParams().id);
  const q = useExposure(id);
  return (
    <>
      <Link to="/exposures" className="xp-back"><Icon name="chevron_left" size={16} className="flip-rtl" />{t("exp.back")}</Link>
      <Q q={q} rows={12}>{(x) => (
        <>
          <div className="xp-hero">
            <div className="grow">
              <h1><span className={`xp-badge ${x.risk_band || "none"}`}>{x.cve_id}</span>
                <span>{x.vendor} {x.product} <span className="mono">{x.version}</span></span>
                <MatchMarker status={x.match_status} /></h1>
              <div className="lead" dir="auto">{x.title || x.description}</div>
              <ScoreChips cvss={x.cvss} cvssVersion={x.cvss_version} severity={x.severity} epssV={x.epss} percentile={x.epss_percentile} kev={x.kev} />
            </div>
            <div className="end">
              <ExposureActions x={toRef(x)} extra={<Link to={`/vulnerabilities/${x.cve_id}`} className="btn"><Icon name="vulnerabilities" />{t("exp.open_vuln")}</Link>} />
            </div>
          </div>
          <div className="grid cols-main-side">
            <div className="col gap-4">
              <div className="grid cols-2">
                <Card title={t("exp.summary")} icon="shield" actions={<Band value={x.risk_band} />}>
                  <ExposureOverview x={x} />
                </Card>
                <Card title={t("exp.risk_explained")} icon="target"><RiskTable risk={x.risk} /></Card>
              </div>
              <ExposureAssetsCard id={x.id} total={x.assets} />
              <Card title={t("exp.tab_evidence")} subtitle={t("exp.evidence_sub")} icon="mapping_review"><EvidenceView x={x} /></Card>
            </div>
            <div className="col gap-4">
              <Card title={t("exp.asset_split")} icon="assets"><AssetSplit servers={x.servers} workstations={x.workstations} /></Card>
              <Card title={t("exp.tasks")} icon="remediation" bodyClass="" actions={<span className="tag">{x.tasks.length}</span>}><TasksList tasks={x.tasks} /></Card>
              <Card title={t("exp.exceptions")} icon="flag" bodyClass="" actions={<span className="tag">{x.exceptions.length}</span>}><ExceptionsList items={x.exceptions} /></Card>
              <Card title={t("exp.history")} icon="clock"><EventsTimeline events={x.events} /></Card>
            </div>
          </div>
        </>
      )}</Q>
    </>
  );
}
