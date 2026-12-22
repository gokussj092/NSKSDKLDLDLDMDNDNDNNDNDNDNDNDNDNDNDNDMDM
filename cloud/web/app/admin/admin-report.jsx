"use client";
import {useCallback,useEffect,useMemo,useState} from "react";
import {useAdminI18n} from "./admin-i18n.jsx";
import {useRouter} from "next/navigation";
import {redirectToAdminLogin} from "./admin-session.jsx";
const useNumber=()=>{const {numberLocale}=useAdminI18n();
 return useMemo(()=>new Intl.NumberFormat(numberLocale),[numberLocale]);};
const size=(n,number)=>n<1024?number.format(n)+" B":n<1024**2?(n/1024).toFixed(1)+" KiB":(n/1024**2).toFixed(2)+" MiB";
const ErrorNames={
 AUTH_FAILED:"Autenticación del archivo",INVALID_CREDENTIALS:"Credenciales incorrectas",
 PASSWORD_REQUIRED:"Se requiere contraseña",HWID_REQUIRED:"Se requiere HWID",
 HWID_PASSWORD_REQUIRED:"Contraseña y HWID necesarios",DECODE_FAILED:"No se pudo descifrar",
 ENGINE_TIMEOUT:"Tiempo de espera agotado",ENGINE_UNAVAILABLE:"Motor no disponible",
 UNSUPPORTED_FORMAT:"Formato sin soporte",UNSUPPORTED_VERSION:"Versión no compatible",
 UNSUPPORTED_CONFIG_VERSION:"Versión de configuración no compatible",REMOTE_PROVIDER_UNAVAILABLE:"Proveedor VPN sin respuesta",
 REMOTE_DECODER_FAILED:"Descifrado remoto fallido",REMOTE_RESPONSE_INVALID:"Respuesta remota inválida",
 REMOTE_INTEGRITY_FAILED:"Error de integridad del proveedor",
 INPUT_TOO_LARGE:"Archivo demasiado grande",OUTPUT_TOO_LARGE:"Resultado excesivo",
 SERVICE_UNAVAILABLE:"Servicio no disponible",SERVICE_MAINTENANCE:"Servicio en mantenimiento",
 OTHER_ERROR:"Otro error controlado"
};
const ErrorNamesEn={
 AUTH_FAILED:"File authentication",INVALID_CREDENTIALS:"Incorrect credentials",
 PASSWORD_REQUIRED:"Password required",HWID_REQUIRED:"HWID required",
 HWID_PASSWORD_REQUIRED:"Password and HWID required",DECODE_FAILED:"Could not decrypt",
 ENGINE_TIMEOUT:"Timed out",ENGINE_UNAVAILABLE:"Engine unavailable",
 UNSUPPORTED_FORMAT:"Unsupported format",UNSUPPORTED_VERSION:"Incompatible version",
 UNSUPPORTED_CONFIG_VERSION:"Incompatible configuration version",REMOTE_PROVIDER_UNAVAILABLE:"VPN provider not responding",
 REMOTE_DECODER_FAILED:"Remote decryption failed",REMOTE_RESPONSE_INVALID:"Invalid remote response",
 REMOTE_INTEGRITY_FAILED:"Provider integrity error",
 INPUT_TOO_LARGE:"File too large",OUTPUT_TOO_LARGE:"Result too large",
 SERVICE_UNAVAILABLE:"Service unavailable",SERVICE_MAINTENANCE:"Service under maintenance",
 OTHER_ERROR:"Other controlled error"
};
const channels=[
 ["files","Archivos y textos","Files and texts"],
 ["httpInjector","HTTP Injector Cloud","HTTP Injector Cloud"],
 ["serverVpn","Server VPN","Server VPN"]
];
function Rate({success,failed,attempts}){
 const total=success+failed; // Warnings and cleared historical errors never dilute the operational success rate.
 return <span>{total?Math.round(success/total*100)+" %":"—"}</span>;
}
function DailyLine({days}){
 const {locale,t}=useAdminI18n();
 const max=Math.max(1,...days.map(d=>d.successfulDecodes),...days.map(d=>d.failedDecodes));
 const points=key=>days.map((d,i)=>{
  const x=18+(days.length===1?0:i*664/(days.length-1));
  const y=165-d[key]/max*138;
  return [x,y];
 });
 const path=key=>points(key).map(([x,y],i)=>(i===0?"M ":"L ")+x.toFixed(1)+" "+y.toFixed(1)).join(" ");
 const sums=days.reduce((total,d)=>total+d.successfulDecodes+d.failedDecodes,0);
 return <section className="admin-card admin-report-card">
  <div className="sp-admin-section-heading"><div><h2>{t("report.dailyTitle")}</h2><p className="muted">{t("report.dailySubtitle")}</p></div>
   <div className="sp-admin-legend"><span><i className="sp-admin-key-success"/> {t("report.correct")}</span><span><i className="sp-admin-key-error"/> {t("report.failed")}</span></div>
  </div>
  {sums===0?<p className="muted">{locale==="en"?"No decryptions recorded in this interval yet.":"Todavía no hay descifrados registrados durante este intervalo."}</p>:
   <div className="sp-admin-line-chart">
    <svg viewBox="0 0 700 190" role="img" aria-label="Serie temporal de descifrados correctos y fallidos" preserveAspectRatio="none">
     {[35,80,125,165].map(y=><line key={y} x1="18" y1={y} x2="682" y2={y} stroke="#313131" strokeWidth="1"/>)}
     <path d={path("successfulDecodes")} stroke="#f7f7f7" strokeWidth="3" fill="none" strokeLinejoin="round" strokeLinecap="round"/>
     <path d={path("failedDecodes")} stroke="#991b1b" strokeWidth="2.5" fill="none" strokeLinejoin="round" strokeLinecap="round"/>
     {days.length===1&&points("successfulDecodes").map(([x,y],i)=><circle key={i} cx={x} cy={y} r="5" fill="#f7f7f7"/>)}
    </svg>
    <div className="sp-admin-chart-labels">{days.map(d=><small key={d.date}>{d.date.slice(5)}</small>)}</div>
   </div>}
 </section>;
}
function HourlyBars({hours}){
 const {locale,t}=useAdminI18n();
 const max=Math.max(1,...hours.map(h=>h.successfulDecodes+h.failedDecodes));
 const total=hours.reduce((n,h)=>n+h.successfulDecodes+h.failedDecodes,0);
 return <section className="admin-card admin-report-card">
  <div className="sp-admin-section-heading"><div><h2>{t("report.hourlyTitle")}</h2><p className="muted">{t("report.hourlySubtitle")}</p></div></div>
  {total===0?<p className="muted">{locale==="en"?"The chart will appear once new operations are recorded by the hourly counter.":"La gráfica aparecerá cuando se registren nuevas operaciones con el contador horario."}</p>:
   <div className="sp-admin-hourly-scroll"><div className="sp-admin-hourly" role="img" aria-label="Número de solicitudes procesadas por hora durante las últimas 48 horas">
    {hours.map((h,i)=><div className="sp-admin-hour" key={h.hour} title={h.hour+": "+(h.successfulDecodes+h.failedDecodes)+" "+t("report.operations")}
     style={{height:Math.max(1,(h.successfulDecodes+h.failedDecodes)/max*100)+"%"}}>
     {(i%8===0)&&<span>{h.hour.slice(11,13)}h</span>}
    </div>)}
   </div></div>}
  <small className="muted">{locale==="en"?"Limited retention. Figures from before this telemetry was deployed are not reconstructed.":"Retención limitada. Las cifras anteriores al despliegue de esta telemetría no se reconstruyen."}</small>
 </section>;
}
function FormatTable({rows,empty,onReset,busy=false}){
 const {locale,t}=useAdminI18n();const number=useNumber();
 return <div className="admin-table-wrap"><table className="admin-table">
  <thead><tr><th>{t("report.formatProvider")}</th><th>{t("report.uses")}</th><th>{t("report.correct")}</th><th>{t("report.newErrors")}</th><th>{t("report.warnings")}</th><th>{t("report.operationalSuccess")}</th>{onReset&&<th>{t("report.resetErrors")}</th>}</tr></thead>
  <tbody>{rows.map(row=><tr key={row.extension}>
   <th scope="row">{row.extension.startsWith("vpn-")?row.extension.slice(4):row.extension==="nur-catalog"?"NUR Tunnel":row.extension==="other"?(locale==="en"?"Unrecognized":"No reconocido"):row.extension==="text"?(locale==="en"?"Text":"Texto"):row.extension==="ehi"?"HTTP Injector Cloud":"."+row.extension}</th>
   <td>{number.format(row.attempts)}</td><td>{number.format(row.successfulDecodes)}</td>
   <td>{number.format(row.failedDecodes)}</td><td>{number.format(row.warnings||0)}</td><td><Rate success={row.successfulDecodes} failed={row.failedDecodes} attempts={row.attempts}/></td>{onReset&&<td><button type="button" className="button subtle" disabled={busy} onClick={()=>onReset(row.extension)} aria-label={t("report.resetErrors")+": "+row.extension}>{t("report.resetErrors")}</button></td>}
  </tr>)}
  {!rows.length&&<tr><td colSpan={onReset?7:6}>{empty||t("report.noOperations")}</td></tr>}
  </tbody></table></div>;
}
function CategoryTable({name,rows,onReset,busy}){
 const {locale}=useAdminI18n();
 return <section className="admin-card admin-report-card"><div className="sp-admin-section-heading"><div><h2>{name}</h2><p className="muted">{locale==="en"?"Engine or provider · processed results":"Motor o proveedor · resultados procesados"}</p></div></div>
  <FormatTable rows={rows} onReset={onReset} busy={busy}/>
 </section>;
}
function Incidents({report,onReset,busy}){
 const {locale,t}=useAdminI18n();const number=useNumber();
 const errorNames=locale==="en"?ErrorNamesEn:ErrorNames;
 const all=report.extensions||[];
 const vpn=all.filter(x=>x.extension.startsWith("vpn-")||x.extension==="nur-catalog");
 const ehi=all.filter(x=>x.extension==="ehi");
 const files=all.filter(x=>!vpn.includes(x)&&!ehi.includes(x));
 const errorSections=(report.serviceErrors||[]).length?[
   [locale==="en"?"Files and texts":"Archivos y textos","files"],["HTTP Injector Cloud","httpInjector"],["Server VPN","serverVpn"]
 ]:[];
 return <>
  <CategoryTable name={locale==="en"?"Files and texts":"Archivos y textos"} rows={files} onReset={onReset} busy={busy}/>
  <CategoryTable name="HTTP Injector Cloud" rows={ehi} onReset={onReset} busy={busy}/>
  <CategoryTable name={locale==="en"?"VPN servers":"Servidores VPN"} rows={vpn} onReset={onReset} busy={busy}/>
  {errorSections.map(([name,id])=><section className="admin-card admin-report-card" key={id}>
   <h2>{locale==="en"?"Errors":"Errores"} · {name}</h2>
   <div className="admin-table-wrap"><table className="admin-table"><thead><tr><th>{locale==="en"?"Reason":"Motivo"}</th><th>{locale==="en"?"Safe code":"Código seguro"}</th><th>{locale==="en"?"Incidents":"Incidentes"}</th></tr></thead>
   <tbody>{(report.serviceErrors||[]).filter(x=>x.service===id).map(e=><tr key={e.code}>
    <td>{errorNames[e.code]||e.code.replaceAll("_"," ")}</td><td><code>{e.code}</code></td><td>{number.format(e.count)}</td>
   </tr>)}
   {!(report.serviceErrors||[]).some(x=>x.service===id)&&<tr><td colSpan={3}>{locale==="en"?"No errors recorded for this service.":"No se registraron errores de este servicio."}</td></tr>}
   </tbody></table></div>
  </section>)}
  <section className="admin-card admin-report-card"><h2>{locale==="en"?"Incidents by extension and code":"Incidencias por extensión y código"}</h2>
   <div className="admin-table-wrap"><table className="admin-table"><thead><tr><th>{t("diag.format")}</th><th>{t("diag.error")}</th><th>{t("diag.count")}</th></tr></thead>
   <tbody>{(report.incidents||[]).map((e,i)=><tr key={e.extension+":"+e.code+":"+i}><td>{e.extension}</td><td>{errorNames[e.code]||e.code}</td><td>{number.format(e.count)}</td></tr>)}
   {!report.incidents?.length&&<tr><td colSpan={3}>{locale==="en"?"No errors recorded.":"No hay errores registrados."}</td></tr>}</tbody></table></div>
  </section>
 </>;
}
function RankedBars({title,subtitle,rows,empty}) {
 const {locale}=useAdminI18n();const number=useNumber();
 empty=empty||(locale==="en"?"Not enough data":"Sin datos suficientes");
 const top=rows.slice(0,10),max=Math.max(1,...top.map(x=>x.value));
 return <section className="admin-card admin-report-card">
  <div className="sp-admin-section-heading"><div><h2>{title}</h2><p className="muted">{subtitle}</p></div></div>
  {!top.length?<p className="muted">{empty}</p>:<div className="sp-admin-ranked">
   {top.map(x=><div className="sp-admin-ranked-row" key={x.label}>
    <div className="sp-admin-ranked-head"><span>{x.label}</span><strong>{number.format(x.value)}</strong></div>
    <div className="sp-admin-ranked-track"><span style={{width:(x.value/max*100)+"%"}}/></div>
   </div>)}
  </div>}
 </section>;
}
function safeCsvCell(value){
 const text=String(value??"").replace(/[\r\n\t]+/g," ").replace(/^[=+\-@]/,"'$&");
 return '"'+text.replaceAll('"','""')+'"';
}
function downloadAggregateCsv(rows,days,locale="es"){
 const lines=[locale==="en"?["Format","Requests","Successful","New errors","Warnings","Success rate (%)"]:["Formato","Solicitudes","Correctos","Errores nuevos","Advertencias","Tasa de exito (%)"],
  ...rows.map(row=>[row.extension,row.attempts,row.successfulDecodes,row.failedDecodes,row.warnings||0,
   row.attempts?(100*row.successfulDecodes/row.attempts).toFixed(1):""])];
 const csv="\uFEFF"+lines.map(row=>row.map(safeCsvCell).join(",")).join("\r\n")+"\r\n";
 const url=URL.createObjectURL(new Blob([csv],{type:"text/csv;charset=utf-8"}));
 const link=document.createElement("a");
 link.href=url;link.download="spdecode-analitica-agregada-"+days+"d.csv";
 document.body.appendChild(link);link.click();link.remove();
 // Revoke after the download gesture has handed the blob to the browser.
 window.setTimeout(()=>URL.revokeObjectURL(url),1000);
}
export default function AdminReport({view="analytics"}){
 const {locale,t,dateLocale}=useAdminI18n();const number=useNumber();
 const errorNames=locale==="en"?ErrorNamesEn:ErrorNames;
 const [days,setDays]=useState(7),[report,setReport]=useState(null),[canWriteErrors,setCanWriteErrors]=useState(false);
 const [loading,setLoading]=useState(true),[error,setError]=useState(""),[resetBusy,setResetBusy]=useState(false),[resetNote,setResetNote]=useState("");
 const [search,setSearch]=useState(""),[category,setCategory]=useState("all"),[sortBy,setSortBy]=useState("attempts");
 const router=useRouter();
 const refresh=useCallback(async signal=>{
  setLoading(true);
  try{
   const response=await fetch("/api/admin/reports?days="+days,{cache:"no-store",credentials:"same-origin",signal});
   if(response.status===401){redirectToAdminLogin();return;}
   if(!response.ok)throw Error("No se pudo consultar el informe ("+response.status+").");
   const json=await response.json();
   if(json.status!=="ok"||!json.report)throw Error("Respuesta inválida del servidor.");
   setReport(json.report);setCanWriteErrors(json.canWriteErrors===true);setError("");
  }catch(err){if(err.name!=="AbortError")setError(err.message||"No se pudo cargar.");}
  finally{if(!signal?.aborted)setLoading(false);}
 },[days,router]);
 useEffect(()=>{const ac=new AbortController();refresh(ac.signal);return()=>ac.abort();},[refresh]);
 async function resetErrors(extension=null){
  if(resetBusy)return;
  const label=extension===null?"TODOS los errores visibles":'los errores de "'+extension+'"';
  if(!window.confirm("¿Reiniciar visualmente "+label+"? Este reinicio crea una línea base; NO borra los contadores Redis originales. Para eliminar registros realmente, utiliza «Purgar errores retenidos»."))return;
  setResetBusy(true);setResetNote("");
  try{
   const response=await fetch("/api/admin/errors/reset",{
    method:"POST",credentials:"same-origin",cache:"no-store",
    headers:{"Content-Type":"application/json","X-SPDecode-Admin-Action":"1"},
    body:JSON.stringify(extension===null?{scope:"all"}:{scope:"format",format:extension}),
   });
   if(response.status===401){redirectToAdminLogin();return;}
   const json=await response.json();
   if(!response.ok||json.status!=="ok")throw Error("No se pudo reiniciar: "+(json.error?.code||response.status));
   setResetNote("Reinicio aplicado en UTC "+new Date(json.reset.at).toLocaleString(dateLocale,{timeZone:"UTC"})+
    ". Formatos afectados: "+json.reset.formatsReset+".");
   await refresh();
  }catch(e){setResetNote(e.message||"Error al reiniciar");}
  finally{setResetBusy(false);}
 }

 async function purgeErrors(){
  if(resetBusy||loading)return;
  const confirm=window.prompt("OPERACIÓN IRREVERSIBLE: elimina los errores retenidos (hasta 8 días), reportes técnicos de error y alertas. Conserva éxitos, advertencias y estadísticas de instalaciones. Para confirmar escribe PURGAR_ERRORES.");
  if(confirm!=="PURGAR_ERRORES")return;
  setResetBusy(true);setResetNote("");setError("");
  try{
   const response=await fetch("/api/admin/errors/purge",{
    method:"POST",credentials:"same-origin",cache:"no-store",
    headers:{"Content-Type":"application/json","X-SPDecode-Admin-Action":"1"},
    body:JSON.stringify({scope:"all",confirmation:"PURGAR_ERRORES"}),
   });
   if(response.status===401){redirectToAdminLogin();return;}
   const data=await response.json();
   if(!response.ok||data.status!=="ok")throw Error("No se completó la purga ("+(data.error?.code||response.status)+").");
   setResetNote("Purga real aplicada: "+number.format(data.purge.removedFailures)+
    " fallos contabilizados y "+number.format(data.purge.removedIncidents)+
    " registros de incidencia eliminados. Los nuevos errores se registrarán normalmente.");
   await refresh();
   window.dispatchEvent(new Event("spdecode:admin-telemetry-changed"));
  }catch(e){setError(e.message||"No fue posible purgar los errores.");}
  finally{setResetBusy(false);}
 }
 const services=report?.serviceBreakdown||[];
 const allFormats=report?.extensions||[];
 const vpnFormats=allFormats.filter(x=>x.extension.startsWith("vpn-")||x.extension==="nur-catalog");
 const fileFormats=allFormats.filter(x=>!x.extension.startsWith("vpn-")&&x.extension!=="nur-catalog"&&x.extension!=="ehi"&&x.extension!=="text"&&x.extension!=="other");
 const filteredFormats=allFormats.filter(x=>{
  const name=x.extension.toLowerCase();
  const wanted=search.trim().toLowerCase();
  const group=x.extension.startsWith("vpn-")||x.extension==="nur-catalog"?"vpn":
   x.extension==="ehi"?"ehi":"files";
  return (!wanted||name.includes(wanted))&&(category==="all"||category===group);
 }).sort((a,b)=>(b[sortBy]||0)-(a[sortBy]||0)||a.extension.localeCompare(b.extension));
 const rowsFor=list=>list.map(x=>({label:x.extension.replace(/^vpn-/,""),value:x.attempts}))
   .sort((a,b)=>b.value-a.value||a.label.localeCompare(b.label));
 return <section className="sp-admin-report">
  <div className="admin-report-toolbar">
   <div className="admin-range" role="group" aria-label={t("report.period")}>
    <button type="button" aria-pressed={days===1} onClick={()=>setDays(1)}>{t("report.todayUtc")}</button>
    <button type="button" aria-pressed={days===7} onClick={()=>setDays(7)}>{t("report.last7")}</button>
   </div>
   <div className="sp-admin-toolbar-actions">{view==="reports"&&canWriteErrors&&<button type="button" className="button subtle" disabled={loading||resetBusy} onClick={()=>resetErrors()}>{t("report.resetIndicator")}</button>}
    {view==="analytics"&&<button type="button" className="button subtle" disabled={!report||loading||!filteredFormats.length} onClick={()=>downloadAggregateCsv(filteredFormats,days,locale)}>{t("report.exportCsv")}</button>}
    <button type="button" className="button subtle" onClick={()=>refresh()} disabled={loading||resetBusy}>{t("report.refresh")}</button></div>
  </div>
  {view==="reports"&&canWriteErrors&&<section className="admin-card sp-admin-purge-panel" aria-label="Limpieza real de errores">
   <div><h2>{t("report.errorsAdmin")}</h2>
    <p className="muted">El reinicio por formato solo ajusta los indicadores. La purga real elimina de Redis los fallos retenidos de todos los servicios, sus incidentes y alertas, sin borrar aciertos, advertencias, instalaciones estimadas ni las configuraciones del servidor. Los nuevos errores aparecerán inmediatamente.</p>
    <small className="muted">Alcance: registros operativos de hasta 8 días. No elimina registros externos del sistema operativo, Nginx ni Docker.</small>
   </div>
   <button type="button" className="button sp-admin-destructive" onClick={purgeErrors} disabled={resetBusy||loading}>
    {resetBusy?t("report.processing"):t("report.purge")}
   </button>
  </section>}
  {error&&<div className="form-message error" role="alert">{error}</div>}
  {resetNote&&<p role="status" className="muted">{resetNote}</p>}
  {loading&&<p className="muted" role="status">{t("report.loading")}</p>}
  {report&&<>
   {view!=="overview"&&<div className="admin-metric-grid">
    <article className="admin-card"><span className="muted">{t("report.processed")}</span><strong>{number.format(report.totalDecodes)}</strong></article>
    <article className="admin-card"><span className="muted">{t("report.correct")}</span><strong>{number.format(report.successfulDecodes)}</strong></article>
    <article className="admin-card"><span className="muted">{t("report.errorsSinceReset")}</span><strong>{number.format(report.failedDecodes)}</strong></article>
    <article className="admin-card"><span className="muted">{t("report.warnings")}</span><strong>{number.format(report.warnings||0)}</strong></article>
    <article className="admin-card"><span className="muted">{t("report.inputProcessed")}</span><strong>{size(report.inputBytes,number)}</strong></article>
   </div>}
   <p className="muted">Las cifras principales son solo de usuarios. El refresco interno de catálogos se muestra aparte y no entra en la tasa de error de usuario. Retención de {report.retentionDays} días. Los informes contienen métricas agregadas, no archivos ni credenciales. La tasa de éxito operativo se calcula con correctos y errores actualmente contabilizados, sin penalizar advertencias. Reiniciar por formato solo mueve la línea base; la purga real elimina los fallos retenidos. Los bytes procesados históricos y las mediciones de latencia se conservan.</p>
   {(report.resets||[]).length>0&&<p className="muted">Reinicios activos por formato: {report.resets.length}. Los errores anteriores al último reinicio quedan excluidos de los indicadores actuales hasta vencer la retención.</p>}
   {view!=="reports"?<>
    <DailyLine days={report.daily||[]}/>
    <HourlyBars hours={report.hourlyLast48||[]}/>
    <div className="sp-admin-charts-grid"><RankedBars title={t("report.topExtensions")} subtitle={locale==="en"?"Top 10 · real operations, including pre-reset results":"Top 10 · operaciones reales, incluidos los resultados previos al reinicio"} rows={rowsFor(fileFormats)}/>
     <RankedBars title={t("report.topCatalogs")} subtitle={locale==="en"?"Top 10 · requested providers and catalogs":"Top 10 · proveedores y catálogos solicitados"} rows={rowsFor(vpnFormats)}/>
     <RankedBars title={t("report.newErrorCodes")} subtitle={locale==="en"?"Only errors after the last reset":"Solo errores posteriores al último reinicio"} rows={(report.errors||[]).map(x=>({label:errorNames[x.code]||x.code,value:x.count}))}/>
     <RankedBars title={t("report.warningCodes")} subtitle={locale==="en"?"Not infrastructure failures":"No equivalen a fallos de infraestructura"} rows={(report.warningCodes||[]).map(x=>({label:errorNames[x.code]||x.code,value:x.count}))}/></div>
    <section className="admin-card admin-report-card"><h2>{t("report.byService")}</h2>
     <div className="admin-table-wrap"><table className="admin-table"><thead><tr><th>{t("report.service")}</th><th>{t("report.correct")}</th><th>{t("report.failed")}</th><th>{t("report.success")}</th></tr></thead>
      <tbody>{channels.map(([id,nameEs,nameEn])=>{const name=locale==="en"?nameEn:nameEs;const item=services.find(x=>x.service===id)||{successfulDecodes:0,failedDecodes:0};return <tr key={id}>
       <th scope="row">{name}</th><td>{number.format(item.successfulDecodes)}</td><td>{number.format(item.failedDecodes)}</td>
       <td><Rate success={item.successfulDecodes} failed={item.failedDecodes} attempts={item.attempts}/></td>
      </tr>;})}</tbody>
     </table></div>
    </section>
    <section className="admin-card admin-report-card"><h2>{locale==="en"?"Internal catalog refresh (not users)":"Refresco interno de catálogos (no usuarios)"}</h2>
     <p className="muted">{locale==="en"?"Scheduler retries of providers, with exponential backoff for dead ones. Excluded from user totals and error rate; shown so provider health stays visible.":"Reintentos del programador sobre proveedores, con espera exponencial para los caídos. Excluido de totales y tasa de error de usuario; se muestra para mantener visible la salud de cada proveedor."}</p>
     <div className="admin-table-wrap"><table className="admin-table"><thead><tr><th>{t("report.formatProvider")}</th><th>{t("report.uses")}</th><th>{t("report.correct")}</th><th>{t("report.failed")}</th><th>{t("report.warnings")}</th></tr></thead>
      <tbody>{(report.internalRefresh?.providers||[]).map(row=><tr key={row.extension}>
       <th scope="row">{row.extension}</th><td>{number.format(row.attempts)}</td>
       <td>{number.format(row.success)}</td><td>{number.format(row.failed)}</td><td>{number.format(row.warnings)}</td>
      </tr>)}
      {!(report.internalRefresh?.providers||[]).length&&<tr><td colSpan={5}>{locale==="en"?"No internal refresh recorded in this period.":"Sin refresco interno registrado en este periodo."}</td></tr>}</tbody>
     </table></div>
    </section>
    {view==="analytics"&&<>
     <section className="admin-card sp-admin-filter-card" aria-label="Filtros de estadísticas">
      <div className="sp-admin-section-heading"><div><h2>{t("report.explore")}</h2>
       <p className="muted">Filtra las cifras agregadas que ya existen en el informe. Ningún filtro se envía a la API.</p></div></div>
      <div className="sp-admin-filter-grid">
       <label>{t("report.searchFormat")}<input type="search" maxLength={80} value={search} onChange={event=>setSearch(event.target.value)} placeholder={locale==="en"?"e.g. npvs or mkk-hyper":"p. ej., npvs o mkk-hyper"}/></label>
       <label>{t("report.service")}<select value={category} onChange={event=>setCategory(event.target.value)}>
        <option value="all">{locale==="en"?"All services":"Todos los servicios"}</option><option value="files">{locale==="en"?"Files and texts":"Archivos y textos"}</option><option value="ehi">HTTP Injector</option><option value="vpn">Server VPN</option>
       </select></label>
       <label>{t("report.sortBy")}<select value={sortBy} onChange={event=>setSortBy(event.target.value)}>
        <option value="attempts">{locale==="en"?"Most operations":"Más operaciones"}</option><option value="successfulDecodes">{locale==="en"?"Most successful":"Más correctos"}</option><option value="failedDecodes">{locale==="en"?"Most new errors":"Más errores nuevos"}</option><option value="warnings">{locale==="en"?"Most warnings":"Más advertencias"}</option>
       </select></label>
      </div>
      <p className="muted">{filteredFormats.length} de {allFormats.length} formatos mostrados · intervalo de {days} día{days===1?"":"s"} UTC.</p>
     </section>
     <CategoryTable name={locale==="en"?"Filtered breakdown by extension and provider":"Desglose filtrado por extensión y proveedor"} rows={filteredFormats} onReset={null} busy={resetBusy}/>
    </>}
   </>:<Incidents report={report} onReset={canWriteErrors?resetErrors:null} busy={resetBusy}/>}
  </>}
 </section>;
}
