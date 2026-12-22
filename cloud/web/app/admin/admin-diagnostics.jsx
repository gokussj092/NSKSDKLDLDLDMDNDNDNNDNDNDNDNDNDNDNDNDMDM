"use client";
import {useEffect,useMemo,useState} from "react";
import {useRouter} from "next/navigation";
import {useAdminI18n} from "./admin-i18n.jsx";
import {redirectToAdminLogin} from "./admin-session.jsx";
const labels={files:"Archivos / texto",httpInjector:"HTTP Injector Cloud",serverVpn:"Server VPN"};
const labelsEn={files:"Files / text",httpInjector:"HTTP Injector Cloud",serverVpn:"Server VPN"};
const operations={"catalog-challenge":"Challenge (descarga)","catalog-session":"Sesión (descarga)","catalog-legacy":"Catálogo legacy","catalog-manifest":"Manifiesto","catalog-chunk":"Fragmento","catalog-watch":"Vigilancia de versión","catalog-client":"Reporte de la app (descarga)"};
const operationsEn={"catalog-challenge":"Challenge (download)","catalog-session":"Session (download)","catalog-legacy":"Legacy catalog","catalog-manifest":"Manifest","catalog-chunk":"Chunk","catalog-watch":"Version watch","catalog-client":"App report (download)"};
const EMPTY_FILTERS={section:"",app:"",kind:"",variant:"",code:""};
export default function AdminDiagnostics({showIncidents=true}){
 const {locale,t,numberLocale,dateLocale}=useAdminI18n();
 const fmt=useMemo(()=>new Intl.NumberFormat(numberLocale),[numberLocale]);
 const serviceLabels=locale==="en"?labelsEn:labels;
 const operationLabels=locale==="en"?operationsEn:operations;
 const [days,setDays]=useState(7),[data,setData]=useState(null),[error,setError]=useState("");
 const [loading,setLoading]=useState(true);
 const [filters,setFilters]=useState(EMPTY_FILTERS);
 const [reload,setReload]=useState(0),[actionBusy,setActionBusy]=useState(false),
  [actionNote,setActionNote]=useState("");
 const [manage,setManage]=useState({problemId:"",state:"reviewing",commit:"",note:"",threadId:""});
 const [deploy,setDeploy]=useState({version:"",commit:"",note:""});
 const router=useRouter();
 const filterQuery=useMemo(()=>{
  const params=new URLSearchParams({days:String(days)});
  for(const [key,value] of Object.entries(filters))if(value)params.set(key,value);
  return params.toString();
 },[days,filters]);
 useEffect(()=>{
  const controller=new AbortController();
  const load=async()=>{
   if(controller.signal.aborted)return;
   setLoading(true);
   try{
    const response=await fetch("/api/admin/incidents?"+filterQuery,
      {credentials:"same-origin",cache:"no-store",signal:controller.signal});
    if(response.status===401){redirectToAdminLogin();return;}
    if(!response.ok)throw Error(t("diag.loadError"));
    const payload=await response.json();
    if(payload.status!=="ok")throw Error(t("diag.invalidData"));
    if(!controller.signal.aborted){setData(payload);setError("");}
   }catch(e){if(e.name!=="AbortError"&&!controller.signal.aborted)setError(e.message);}
   finally{if(!controller.signal.aborted)setLoading(false);}
  };
  load();
  window.addEventListener("spdecode:admin-telemetry-changed",load);
  return()=>{controller.abort();window.removeEventListener("spdecode:admin-telemetry-changed",load);};
  // t changes with locale; refetching on language switch is harmless.
  // eslint-disable-next-line react-hooks/exhaustive-deps
 },[filterQuery,router,locale,reload]);
 const detailed=data?.detailedErrors||{total:0,rows:[],frequent:[],byApp:[],
  facets:{sections:[],apps:[],kinds:[],variants:[],codes:[]},sample:[]};
 const facetOptions=(list,selected)=>{
  const values=(list||[]).map(item=>item.value);
  return selected&&!values.includes(selected)?[selected,...values]:values;
 };
 const filterSelect=(key,label,list)=><label key={key}>{label}
  <select value={filters[key]} onChange={event=>setFilters(current=>({...current,[key]:event.target.value}))}>
   <option value="">{t("common.all")}</option>
   {facetOptions(list,filters[key]).map(value=><option key={value} value={value}>{value}</option>)}
  </select></label>;
 const obs=data?.observability||{top10:[],byCause:[],problems:[],alerts:[],
  samples:[],live:[],deployments:[],partials:{fields:[]},period:{}};
 const routeLabel=route=>t({file:"diag.obsRouteFile",text:"diag.obsRouteText",
  cloud:"diag.obsRouteCloud",live:"diag.obsRouteLive"}[route]||"diag.obsRouteOther");
 const stateLabel=state=>t({new:"diag.obsStateNew",reviewing:"diag.obsStateReviewing",
  fixed:"diag.obsStateFixed",verified:"diag.obsStateVerified",
  regressed:"diag.obsStateRegressed"}[state]||"diag.obsStateNew");
 const obsAction=async body=>{
  if(actionBusy)return;setActionBusy(true);setActionNote("");
  try{
   const response=await fetch("/api/admin/incidents",{method:"POST",
    credentials:"same-origin",cache:"no-store",
    headers:{"Content-Type":"application/json","X-SPDecode-Admin-Action":"1"},
    body:JSON.stringify(body)});
   if(response.status===401){redirectToAdminLogin();return;}
   const payload=await response.json().catch(()=>null);
   if(!response.ok||payload?.status!=="ok")throw Error(t("diag.obsActionError"));
   setActionNote(t("diag.obsActionOk"));setReload(value=>value+1);
  }catch(e){setActionNote(e.message||t("diag.obsActionError"));}
  finally{setActionBusy(false);}
 };
 const topFrequent=detailed.frequent?.[0]||null;
 const topApp=detailed.byApp?.[0]||null;
 return <section className="sp-admin-diagnostics">
  <div className="admin-report-toolbar">
   <h2>{t("diag.title")}</h2>
   <div className="admin-range" role="group" aria-label={t("diag.period")}>
    <button type="button" aria-pressed={days===1} onClick={()=>setDays(1)}>{t("common.today")}</button>
    <button type="button" aria-pressed={days===7} onClick={()=>setDays(7)}>{t("common.days7")}</button>
   </div>
  </div>
  {loading&&<p role="status" className="muted">{t("diag.loading")}</p>}
  {error&&<p className="form-message error" role="alert">{error}</p>}
  {data&&<>
   <div className="admin-metric-grid">
    <article className="admin-card"><span className="muted">{t("diag.activeToday")}</span>
     <strong>{fmt.format(data.installations.activeToday)}</strong><small className="muted">{t("diag.cloudEstimate")}</small></article>
    <article className="admin-card"><span className="muted">{t("diag.active30")}</span>
     <strong>{fmt.format(data.installations.activeLast30Days)}</strong><small className="muted">{t("diag.notUnique")}</small></article>
    <article className="admin-card"><span className="muted">{t("diag.currentErrors")}</span>
     <strong>{fmt.format(data.incidents.filter(x=>x.severity!=="warning").length)}</strong><small className="muted">{locale==="en"?"Since the corresponding reset · limited sample":"Desde el reinicio correspondiente · muestra limitada"}</small></article>
    <article className="admin-card"><span className="muted">{t("diag.warnings")}</span>
     <strong>{fmt.format(data.incidents.filter(x=>x.severity==="warning").length)}</strong><small className="muted">{locale==="en"?"Not operational failures":"No son fallos operativos"}</small></article>
    <article className="admin-card"><span className="muted">{t("diag.catalogErrors")}</span>
     <strong>{fmt.format(data.incidents.filter(x=>x.operation).length)}</strong><small className="muted">{locale==="en"?"Session, legacy, manifest and chunks · per-minute deduplicated sample":"Sesión, legacy, manifiesto y fragmentos · muestra deduplicada por minuto"}</small></article>
    <article className="admin-card"><span className="muted">{t("diag.manualReports")}</span>
     <strong>{fmt.format(data.incidents.filter(x=>x.source==="user").length)}</strong><small className="muted">{locale==="en"?"Sent explicitly":"Enviados expresamente"}</small></article>
   </div>
   <p className="muted">{locale==="en"
     ?"Installations are estimates of devices that accepted the Cloud terms and were active. They do not represent unique people. No identifiers are stored in clear text and incidents never include files."
     :"Las instalaciones son estimaciones de dispositivos que aceptaron las condiciones Cloud y estuvieron activos. No representan personas únicas. No se almacenan identificadores en claro y los incidentes no incluyen archivos."}</p>
   {showIncidents&&<section className="admin-card admin-report-card">
    <h2>{t("diag.detailedTitle")}</h2>
    <div className="admin-metric-grid">
     <article className="admin-card"><span className="muted">{t("diag.detailedTotal")}</span>
      <strong>{fmt.format(detailed.total||0)}</strong></article>
     <article className="admin-card"><span className="muted">{t("diag.appsAffected")}</span>
      <strong>{fmt.format(detailed.byApp?.length||0)}</strong></article>
     <article className="admin-card"><span className="muted">{t("diag.topCode")}</span>
      <strong>{topFrequent?topFrequent.code:"—"}</strong>
      {topFrequent&&<small className="muted">{fmt.format(topFrequent.count)} · {topFrequent.app}</small>}</article>
     <article className="admin-card"><span className="muted">{t("diag.topApp")}</span>
      <strong>{topApp?topApp.app:"—"}</strong>
      {topApp&&<small className="muted">{fmt.format(topApp.count)} · {topApp.share} %</small>}</article>
    </div>
    <div className="sp-admin-diag-filters">
     {filterSelect("section",t("diag.filterSection"),detailed.facets?.sections)}
     {filterSelect("app",t("diag.filterApp"),detailed.facets?.apps)}
     {filterSelect("kind",t("diag.filterKind"),detailed.facets?.kinds)}
     {filterSelect("variant",t("diag.filterVariant"),detailed.facets?.variants)}
     {filterSelect("code",t("diag.filterCode"),detailed.facets?.codes)}
     <button type="button" className="button" onClick={()=>setFilters(EMPTY_FILTERS)}
      disabled={!Object.values(filters).some(Boolean)}>{t("diag.clearFilters")}</button>
    </div>
    <h3>{t("diag.frequent")}</h3>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>{t("diag.filterSection")}</th><th>{t("diag.filterApp")}</th><th>{t("diag.filterKind")}</th>
     <th>{t("diag.filterVariant")}</th><th>{t("diag.code")}</th><th>{t("diag.count")}</th>
    </tr></thead><tbody>
     {(detailed.frequent||[]).map(row=><tr key={[row.section,row.app,row.kind,row.variant,row.code].join(":")}>
      <td>{row.section}</td><td>{row.app}</td><td>{row.kind}</td><td>{row.variant}</td>
      <td><code>{row.code}</code></td><td>{fmt.format(row.count)}</td>
     </tr>)}
     {!(detailed.frequent||[]).length&&<tr><td colSpan={6}>{t("diag.noDetailed")}</td></tr>}
    </tbody></table></div>
    <h3>{t("diag.byApp")}</h3>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>{t("diag.filterApp")}</th><th>{t("diag.count")}</th><th>{t("diag.share")}</th><th>{t("diag.topCodeForApp")}</th>
    </tr></thead><tbody>
     {(detailed.byApp||[]).map(row=><tr key={row.app}>
      <td>{row.app}</td><td>{fmt.format(row.count)}</td><td>{row.share} %</td>
      <td>{row.topCode?<code>{row.topCode}</code>:"—"}</td>
     </tr>)}
     {!(detailed.byApp||[]).length&&<tr><td colSpan={4}>{t("diag.noDetailed")}</td></tr>}
    </tbody></table></div>
    <h3>{t("diag.sample")}</h3>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>UTC</th><th>{t("diag.filterSection")}</th><th>{t("diag.filterApp")}</th>
     <th>{t("diag.filterKind")}</th><th>{t("diag.filterVariant")}</th><th>{t("diag.code")}</th>
     <th>{t("diag.source")}</th><th>{t("diag.versionSdk")}</th>
    </tr></thead><tbody>
     {(detailed.sample||[]).map(row=><tr key={row.id}>
      <td>{new Date(row.at).toLocaleString(dateLocale,{timeZone:"UTC"})}</td>
      <td>{row.section}</td><td>{row.app}</td><td>{row.kind}</td><td>{row.variant}</td>
      <td><code>{row.code}</code></td>
      <td>{row.source==="user"?t("diag.user"):t("diag.server")}</td>
      <td>{row.appVersion||"—"}{row.versionCode?" ("+row.versionCode+")":""}
       {row.sdk?<><br/><small className="muted">Android SDK {row.sdk}</small></>:null}</td>
     </tr>)}
     {!(detailed.sample||[]).length&&<tr><td colSpan={8}>{t("diag.noSample")}</td></tr>}
    </tbody></table></div>
    <p className="muted">{locale==="en"
      ?"Aggregate counts every detailed failure by section, app, type, variant and code; the sample is deduplicated per minute. No file names, payloads, credentials, URLs or identities are stored."
      :"El agregado cuenta cada error detallado por sección, app, tipo, variante y código; la muestra se deduplica por minuto. No se almacenan nombres de archivo, contenidos, credenciales, URLs ni identidades."}</p>
   </section>}
   {showIncidents&&<section className="admin-card admin-report-card">
    <h2>{t("diag.obsTitle")}</h2>
    <p className="muted">{locale==="en"
      ?"Problems grouped by cause with app, route (file/text/cloud/live), variant, versions and dates. Alerts for new or regressed problems are only queued for 06:30–21:30 America/Tijuana; nothing is sent outside that window. Samples carry format, variant, size bucket and code only — never content, credentials or client data. Support links are internal and shown masked."
      :"Problemas agrupados por causa con app, ruta (archivo/texto/nube/vivo), variante, versiones y fechas. Los avisos de problema nuevo o que regresó solo se encolan para 06:30–21:30 America/Tijuana; no se envía nada fuera de ese horario. Las muestras llevan solo formato, variante, tamaño y código, nunca contenido, credenciales ni datos del cliente. Los enlaces de soporte son internos y se muestran enmascarados."}</p>
    {actionNote&&<p role="status" className="muted">{actionNote}</p>}
    <h3>{t("diag.obsTop10")}</h3>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>#</th><th>{t("diag.obsCause")}</th><th>{t("diag.filterApp")}</th><th>{t("diag.obsRoute")}</th>
     <th>{t("diag.filterVariant")}</th><th>{t("diag.code")}</th><th>{t("diag.obsState")}</th>
     <th>{t("diag.obsPeriod")}</th><th>{t("diag.share")}</th><th>{t("diag.obsVersions")}</th>
     <th>{t("diag.obsSupport")}</th><th>{t("diag.obsLast")}</th>
    </tr></thead><tbody>
     {(obs.top10||[]).map((row,index)=><tr key={row.id}>
      <td>{index+1}</td><td>{row.cause}</td><td>{row.app}</td><td>{routeLabel(row.route)}</td>
      <td>{row.variant}</td><td><code>{row.code}</code></td><td>{stateLabel(row.state)}
       {row.commit?<><br/><small className="muted"><code>{row.commit.slice(0,8)}</code></small></>:null}</td>
      <td>{fmt.format(row.periodCount)}</td><td>{row.share??"—"} %</td>
      <td>{(row.versions||[]).map(v=>v.version+" ("+v.count+")").join(", ")||"—"}</td>
      <td>{fmt.format(row.supportLinks||0)}</td>
      <td>{row.lastSeen?new Date(row.lastSeen).toLocaleString(dateLocale,{timeZone:"UTC"}):"—"}</td>
     </tr>)}
     {!(obs.top10||[]).length&&<tr><td colSpan={12}>{t("diag.obsNoProblems")}</td></tr>}
    </tbody></table></div>
    <h3>{t("diag.obsByCause")}</h3>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>{t("diag.obsCause")}</th><th>{t("diag.obsPeriod")}</th><th>{t("diag.obsTotal")}</th><th>{t("diag.obsProblem")}</th>
    </tr></thead><tbody>
     {(obs.byCause||[]).map(group=><tr key={group.cause}>
      <td>{group.cause}</td><td>{fmt.format(group.periodCount)}</td><td>{fmt.format(group.count)}</td>
      <td>{group.problems.map(p=>p.app+" · "+routeLabel(p.route)+" · "+p.variant+" · "+p.code+
        " · "+stateLabel(p.state)+" · "+fmt.format(p.periodCount)).join(" | ")}</td>
     </tr>)}
     {!(obs.byCause||[]).length&&<tr><td colSpan={4}>{t("diag.obsNoProblems")}</td></tr>}
    </tbody></table></div>
    <h3>{t("diag.obsSuccess")}</h3>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>{t("diag.filterApp")}</th><th>{t("diag.obsRoute")}</th><th>{t("diag.obsAttempts")}</th>
     <th>{t("diag.obsSuccessRate")}</th><th>{t("diag.obsPartialRate")}</th><th>{t("diag.obsFailureRate")}</th>
    </tr></thead><tbody>
     {(obs.period?.byAppRoute||[]).map(row=><tr key={row.app+"|"+row.route}>
      <td>{row.app}</td><td>{routeLabel(row.route)}</td><td>{fmt.format(row.attempts)}</td>
      <td>{row.successRate??"—"} %</td><td>{row.partialRate??"—"} %</td><td>{row.failureRate??"—"} %</td>
     </tr>)}
     {!(obs.period?.byAppRoute||[]).length&&<tr><td colSpan={6}>{t("diag.obsNoProblems")}</td></tr>}
    </tbody></table></div>
    <h3>{t("diag.obsByVersion")}</h3>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>{t("diag.obsVersion")}</th><th>{t("diag.obsAttempts")}</th><th>{t("diag.obsSuccessRate")}</th>
     <th>{t("diag.obsPartialRate")}</th><th>{t("diag.obsFailureRate")}</th>
    </tr></thead><tbody>
     {(obs.period?.byVersion||[]).map(row=><tr key={row.version}>
      <td>{row.version}</td><td>{fmt.format(row.attempts)}</td>
      <td>{row.successRate??"—"} %</td><td>{row.partialRate??"—"} %</td><td>{row.failureRate??"—"} %</td>
     </tr>)}
     {!(obs.period?.byVersion||[]).length&&<tr><td colSpan={5}>{t("diag.obsNoProblems")}</td></tr>}
    </tbody></table></div>
    <h3>{t("diag.obsDeployments")}</h3>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>UTC</th><th>{t("diag.obsVersion")}</th><th>{t("diag.obsCommit")}</th>
     <th>{t("diag.obsBefore")}</th><th>{t("diag.obsAfter")}</th><th>{t("diag.obsNote")}</th>
    </tr></thead><tbody>
     {(obs.deployments||[]).map(row=><tr key={row.id}>
      <td>{new Date(row.at).toLocaleString(dateLocale,{timeZone:"UTC"})}</td>
      <td>{row.version}</td><td><code>{row.commit?row.commit.slice(0,8):"—"}</code></td>
      <td>{row.before?fmt.format(row.before.attempts)+" · "+(row.before.successRate??"—")+" %":"—"}</td>
      <td>{row.after?fmt.format(row.after.attempts)+" · "+(row.after.successRate??"—")+" %":"—"}</td>
      <td>{row.note||"—"}</td>
     </tr>)}
     {!(obs.deployments||[]).length&&<tr><td colSpan={6}>{t("diag.obsNoProblems")}</td></tr>}
    </tbody></table></div>
    <h3>{t("diag.obsPartials")}</h3>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>{t("diag.filterApp")}</th><th>{t("diag.obsRoute")}</th><th>{t("diag.obsField")}</th><th>{t("diag.count")}</th>
    </tr></thead><tbody>
     {(obs.partials?.fields||[]).map(row=><tr key={row.app+"|"+row.route+"|"+row.field}>
      <td>{row.app}</td><td>{routeLabel(row.route)}</td><td><code>{row.field}</code></td>
      <td>{fmt.format(row.count)}</td>
     </tr>)}
     {!(obs.partials?.fields||[]).length&&<tr><td colSpan={4}>{t("diag.obsNoProblems")}</td></tr>}
    </tbody></table></div>
    <h3>{t("diag.obsLive")}</h3>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>{t("diag.obsOrigin")}</th><th>{t("diag.obsAttempts")}</th><th>{t("diag.obsSuccessRate")}</th>
     <th>{t("diag.failures")}</th><th>{t("diag.obsCause")}</th><th>{t("diag.obsMeanLatency")}</th>
     <th>{t("diag.obsLastSuccess")}</th>
    </tr></thead><tbody>
     {(obs.live||[]).map(row=><tr key={row.origin}>
      <td>{row.origin}</td><td>{fmt.format(row.attempts)}</td>
      <td>{row.successRate??"—"} %</td><td>{fmt.format(row.failed)}</td>
      <td>{row.causes.map(c=>c.cause+" ("+c.count+")").join(", ")||"—"}</td>
      <td>{row.meanLatencyMs===null?"—":fmt.format(row.meanLatencyMs)+" ms"}</td>
      <td>{row.lastSuccessAt?new Date(row.lastSuccessAt).toLocaleString(dateLocale,{timeZone:"UTC"}):"—"}</td>
     </tr>)}
     {!(obs.live||[]).length&&<tr><td colSpan={7}>{t("diag.obsNoProblems")}</td></tr>}
    </tbody></table></div>
    <h3>{t("diag.obsAlerts")}</h3>
    <p className="muted">{t("diag.obsReady")}: {fmt.format(obs.alertQueue?.ready||0)} ·
     {" "}{t("diag.obsQueued")}: {fmt.format(obs.alertQueue?.queued||0)} · 06:30–21:30 America/Tijuana</p>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>UTC</th><th>{t("diag.obsAlertType")}</th><th>{t("diag.filterApp")}</th><th>{t("diag.obsRoute")}</th>
     <th>{t("diag.code")}</th><th>{t("diag.obsState")}</th><th>{t("diag.obsDeliverAfter")}</th>
    </tr></thead><tbody>
     {(obs.alerts||[]).map(row=><tr key={row.id}>
      <td>{new Date(row.at).toLocaleString(dateLocale,{timeZone:"UTC"})}</td>
      <td>{row.type==="regressed"?t("diag.obsStateRegressed"):t("diag.obsStateNew")}</td>
      <td>{row.app}</td><td>{routeLabel(row.route)}</td><td><code>{row.code}</code></td>
      <td>{row.status==="ready"?t("diag.obsReady"):t("diag.obsQueued")}</td>
      <td>{new Date(row.deliverAfter).toLocaleString(dateLocale,{timeZone:"America/Tijuana"})}</td>
     </tr>)}
     {!(obs.alerts||[]).length&&<tr><td colSpan={7}>{t("diag.obsNoProblems")}</td></tr>}
    </tbody></table></div>
    <h3>{t("diag.obsSafeSamples")}</h3>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>UTC</th><th>{t("diag.filterApp")}</th><th>{t("diag.format")}</th><th>{t("diag.obsRoute")}</th>
     <th>{t("diag.filterVariant")}</th><th>{t("diag.size")}</th><th>{t("diag.code")}</th><th>{t("diag.obsVersion")}</th>
    </tr></thead><tbody>
     {(obs.samples||[]).map(row=><tr key={row.id}>
      <td>{new Date(row.at).toLocaleString(dateLocale,{timeZone:"UTC"})}</td>
      <td>{row.app}</td><td>{row.format}</td><td>{routeLabel(row.route)}</td>
      <td>{row.variant}</td><td>{row.sizeBucket}</td><td><code>{row.code}</code></td><td>{row.version}</td>
     </tr>)}
     {!(obs.samples||[]).length&&<tr><td colSpan={8}>{t("diag.noSample")}</td></tr>}
    </tbody></table></div>
    {data?.canWriteErrors&&<><h3>{t("diag.obsManage")}</h3>
    <div className="sp-admin-diag-filters sp-obs-forms">
     <label>{t("diag.obsProblem")}
      <select value={manage.problemId} onChange={e=>setManage(m=>({...m,problemId:e.target.value}))}>
       <option value="">—</option>
       {(obs.problems||[]).map(p=><option key={p.id} value={p.id}>
        {p.app} · {routeLabel(p.route)} · {p.variant} · {p.code} · {stateLabel(p.state)}</option>)}
      </select></label>
     <label>{t("diag.obsState")}
      <select value={manage.state} onChange={e=>setManage(m=>({...m,state:e.target.value}))}>
       {["new","reviewing","fixed","verified","regressed"].map(state=>
        <option key={state} value={state}>{stateLabel(state)}</option>)}
      </select></label>
     <label>{t("diag.obsCommit")}
      <input value={manage.commit} maxLength={40} onChange={e=>setManage(m=>({...m,commit:e.target.value}))}/></label>
     <label>{t("diag.obsNote")}
      <input value={manage.note} maxLength={280} onChange={e=>setManage(m=>({...m,note:e.target.value}))}/></label>
     <button type="button" className="button" disabled={!manage.problemId||actionBusy}
      onClick={()=>obsAction({action:"problem-state",problemId:manage.problemId,
       state:manage.state,commit:manage.commit||undefined,note:manage.note||undefined})}>
      {t("diag.obsSave")}</button>
     <label>{t("diag.obsThreadId")}
      <input value={manage.threadId} maxLength={36} onChange={e=>setManage(m=>({...m,threadId:e.target.value}))}/></label>
     <button type="button" className="button" disabled={!manage.problemId||!manage.threadId||actionBusy}
      onClick={()=>obsAction({action:"support-link",problemId:manage.problemId,threadId:manage.threadId})}>
      {t("diag.obsLink")}</button>
    </div>
    <div className="sp-admin-diag-filters sp-obs-forms">
     <label>{t("diag.obsVersion")}
      <input value={deploy.version} maxLength={15} placeholder="1.1.50"
       onChange={e=>setDeploy(d=>({...d,version:e.target.value}))}/></label>
     <label>{t("diag.obsCommit")}
      <input value={deploy.commit} maxLength={40} onChange={e=>setDeploy(d=>({...d,commit:e.target.value}))}/></label>
     <label>{t("diag.obsNote")}
      <input value={deploy.note} maxLength={280} onChange={e=>setDeploy(d=>({...d,note:e.target.value}))}/></label>
     <button type="button" className="button" disabled={!deploy.version||actionBusy}
      onClick={()=>obsAction({action:"deployment",version:deploy.version,
       commit:deploy.commit||undefined,note:deploy.note||undefined})}>
      {t("diag.obsMarkDeploy")}</button>
    </div></>}
   </section>}
   {showIncidents&&<section className="admin-card admin-report-card">
    <h2>{t("diag.catalogAggregate")}</h2>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>{t("diag.operation")}</th><th>{t("diag.stage")}</th><th>{t("diag.code")}</th><th>{t("diag.versionCode")}</th><th>Android SDK</th><th>{t("diag.failures")}</th>
    </tr></thead><tbody>
     {(data.catalogDownloads||[]).map(row=><tr key={[row.operation,row.stage,row.code,row.versionCode,row.sdk].join(":")}>
      <td>{operationLabels[row.operation]||row.operation}</td><td>{row.stage}</td>
      <td><code>{row.code}</code></td><td>{row.versionCode??"—"}</td>
      <td>{row.sdk??"—"}</td><td>{fmt.format(row.count)}</td>
     </tr>)}
     {!(data.catalogDownloads||[]).length&&<tr><td colSpan={6}>{t("diag.noCatalog")}</td></tr>}
    </tbody></table></div>
    <p className="muted">{locale==="en"
      ?"Aggregate counter of every session, legacy catalog, manifest, chunk and version-watch failure. No IP or identity; the incident list below is a per-minute deduplicated sample."
      :"Contador agregado de todos los fallos de sesión, catálogo legacy, manifiesto, fragmentos y vigilancia de versión. Sin IP ni identidad; la lista de incidentes de abajo es una muestra deduplicada por minuto."}</p>
   </section>}
   {showIncidents&&<section className="admin-card admin-report-card">
    <h2>{t("diag.recentIncidents")}</h2>
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>UTC</th><th>{t("diag.state")}</th><th>{t("diag.source")}</th><th>{t("diag.service")}</th><th>{t("diag.format")}</th><th>{t("diag.code")}</th><th>{t("diag.operationStage")}</th><th>{t("diag.versionSdk")}</th><th>{t("diag.size")}</th><th>{t("diag.reference")}</th>
    </tr></thead><tbody>
     {data.incidents.map(row=><tr key={row.id}>
      <td>{new Date(row.at).toLocaleString(dateLocale,{timeZone:"UTC"})}</td>
      <td>{row.severity==="warning"?t("diag.warning"):t("diag.error")}</td><td>{row.source==="user"?t("diag.user"):t("diag.server")}</td>
      <td>{serviceLabels[row.service]||t("diag.other")}</td><td>{row.format}</td>
      <td><code>{row.code}</code>{row.detail&&row.detail!==row.code?<><br/><small className="muted">{row.detail}</small></>:null}</td>
      <td>{row.operation?<>{operationLabels[row.operation]||row.operation}<br/><small className="muted">{row.stage||"—"}{row.status?" · HTTP "+row.status:""}</small></>: "—"}</td>
      <td>{row.appVersion&&row.appVersion!=="not-provided"?row.appVersion:"—"}{row.versionCode?" ("+row.versionCode+")":""}{row.sdk?<><br/><small className="muted">Android SDK {row.sdk}</small></>:null}</td>
      <td>{row.sizeBucket}</td>
      <td title={row.id}><code>{row.id.slice(0,8)}</code></td>
     </tr>)}
     {!data.incidents.length&&<tr><td colSpan={10}>{t("diag.noIncidents")}</td></tr>}
    </tbody></table></div>
    <p className="muted">{locale==="en"
      ?"Retention: "+data.retentionDays+" days, at most 150 records per day. Password/HWID requests and cancellations do not create automatic incidents. Incompatible versions are classified as warnings. Error reset is managed in Reports."
      :"Retención: "+data.retentionDays+" días, máximo 150 registros por día. Las solicitudes de contraseña/HWID y las cancelaciones no crean incidencias automáticas. Las versiones incompatibles se clasifican como advertencias. El reinicio de errores se gestiona en Informes."}</p>
   </section>}
  </>}
 </section>;
}
