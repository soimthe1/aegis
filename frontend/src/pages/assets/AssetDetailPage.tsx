import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Icon } from "../../components/Icon";
import { Q } from "../../components/ui";
import { useT } from "../../lib/i18n";
import { AssetHead, AssetOverview, AssetTabs, useAsset, type AssetTab } from "./AssetView";

export default function AssetDetailPage() {
  const t = useT();
  const id = Number(useParams().id);
  const q = useAsset(id);
  const [tab, setTab] = useState<AssetTab>("vulnerabilities");
  return (
    <>
      <Link to="/assets" className="xp-back"><Icon name="chevron_left" size={16} className="flip-rtl" />{t("ast.back")}</Link>
      <Q q={q} rows={12}>{(a) => (
        <>
          <div className="xp-hero">
            <div className="grow"><AssetHead a={a} /></div>
            <div className="end">
              <Link to={`/exposures?asset_id=${a.id}`} className="btn primary"><Icon name="exposures" />{t("ast.view_exposures")}</Link>
            </div>
          </div>
          <div className="as-detail">
            <section className="card pad"><AssetOverview a={a} /></section>
            <section className="card" style={{ minWidth: 0 }}><AssetTabs a={a} tab={tab} onTab={setTab} full /></section>
          </div>
        </>
      )}</Q>
    </>
  );
}
