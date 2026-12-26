"use client";
import {useCallback,useEffect,useState} from "react";
import {useRouter} from "next/navigation";
import {redirectToAdminLogin} from "./admin-session.jsx";
const fmt=new Intl.NumberFormat("es-MX");
const percent=n=>n===null||n===undefined?"Sin datos":n.toFixed(1)+" %";
const ms=n=>n===null||n===undefined?"Sin muestras":fmt.format(n)+" ms";
const time=s=>s?new Date(s).toLocaleString("es-MX",{timeZone:"UTC"})+" UTC":"—";
const reason={network:"Red/proveedor",timeout:"Tiempo agotado",
 engine:"Motor",response:"Respuesta incorrecta",compatibility:"Incompatibilidad",
 other:"Otro"};
function Panel({title,subtitle,children}){
 return <section className="admin-card admin-report-card">
  <div className="sp-admin-section-heading"><div><h2>{title}</h2><p className="muted">{subtitle}</p></div></div>
  {children}
 </section>;
}
export default function AdminObservability({mode="analytics"}){
 const [days,setDays]=useState(7),[data,setData]=useState(null),
  [error,setError]=useState(""),[loading,setLoading]=useState(true),[actionBusy,setActionBusy]=useState(false),[actionNote,setActionNote]=useState("");
 const router=useRouter();
 const refresh=useCallback(async(signal,quiet=false)=>{
  if(!quiet)setLoading(true);
  try{
   const response=await fetch("/api/admin/observability?days="+days,
    {credentials:"same-origin",cache:"no-store",signal});
   if(response.status===401){redirectToAdminLogin();return;}
   if(!response.ok)throw Error("No se pudo consultar el estado operativo.");
   const json=await response.json();
   if(json.status!=="ok")throw Error("Respuesta de observabilidad inválida.");
   if(!signal?.aborted){setData(json);setError("");}
  }catch(err){if(err.name!=="AbortError")setError(err.message||"Error de observabilidad");}
  finally{if(!signal?.aborted)setLoading(false);}
 },[days,router]);
 useEffect(()=>{
  const controller=new AbortController();
  refresh(controller.signal);
  const timer=setInterval(()=>{if(!controller.signal.aborted)refresh(controller.signal,true);},60000);
  const notify=()=>{if(!controller.signal.aborted)refresh(controller.signal,true);};
  window.addEventListener("spdecode:admin-telemetry-changed",notify);
  return()=>{controller.abort();clearInterval(timer);window.removeEventListener("spdecode:admin-telemetry-changed",notify);};
 },[refresh]);
 async function clearAlerts(){
  if(actionBusy||loading)return;
  if(!window.confirm("¿Vaciar las alertas operativas actuales? Los fallos estadísticos, descifrados y contadores NO se borrarán. Nuevas alertas podrán activarse normalmente."))return;
  setActionBusy(true);setActionNote("");
  try{
   const response=await fetch("/api/admin/alerts/clear",{
    method:"POST",credentials:"same-origin",cache:"no-store",
    headers:{"Content-Type":"application/json","X-SPDecode-Admin-Action":"1"},
    body:JSON.stringify({confirmation:"VACIAR_ALERTAS"}),
   });
   if(response.status===401){redirectToAdminLogin();return;}
   const result=await response.json();
   if(!response.ok||result.status!=="ok")throw Error("No se pudieron limpiar las alertas.");
   setActionNote("Se eliminaron "+fmt.format(result.cleared.removedAlerts)+" alertas registradas.");
   await refresh(undefined,true);
  }catch(e){setError(e.message||"Error al limpiar alertas.");}
  finally{setActionBusy(false);}
 }
 async function setPause(paused){
  if(actionBusy||loading)return;
  if(!window.confirm(paused?"¿Silenciar nuevas alertas durante 60 minutos? Los errores seguirán registrándose y los motores continuarán operando.":"¿Reactivar las alertas automáticas ahora?"))return;
  setActionBusy(true);setActionNote("");
  try{
   const response=await fetch("/api/admin/alerts/pause",{
    method:"POST",credentials:"same-origin",cache:"no-store",
    headers:{"Content-Type":"application/json","X-SPDecode-Admin-Action":"1"},
    body:JSON.stringify({paused}),
   });
   if(response.status===401){redirectToAdminLogin();return;}
   const result=await response.json();
   if(!response.ok||result.status!=="ok")throw Error("No se pudo modificar la pausa.");
   setActionNote(paused?"Alertas silenciadas durante un máximo de 60 minutos.":"Alertas automáticas reactivadas.");
   await refresh(undefined,true);
  }catch(e){setError(e.message||"No se pudo actualizar el estado.");}
  finally{setActionBusy(false);}
 }
 const ops=data?.observability||{},health=data?.health||{};
 const comparison=data?.report?.comparisons||[];
 const perf=ops.performance||[],alerts=ops.alerts||[];
 return <section className="sp-admin-observability" aria-label="Observabilidad operativa">
  <div className="admin-report-toolbar">
   <h2>Observabilidad operativa</h2>
   <div className="sp-admin-toolbar-actions">
    <div className="admin-range" role="group" aria-label="Periodo de observabilidad">
     {[[1,"Hoy"],[7,"Semana · 7 días"],[30,"Mes · 30 días"],[90,"3 meses · 90 días"]]
      .map(([value,label])=><button key={value} type="button" aria-pressed={days===value}
       onClick={()=>setDays(value)}>{label}</button>)}
    </div>
    <button type="button" className="button subtle" onClick={()=>refresh()} disabled={loading}>Actualizar</button>
   </div>
  </div>
  {error&&<p role="alert" className="form-message error">{error}</p>}
  {actionNote&&<p role="status" className="muted">{actionNote}</p>}
  {loading&&<p className="muted" role="status">Consultando telemetría agregada…</p>}
  {data&&<>
   <div className="sp-admin-charts-grid sp-admin-observability-head">
    {mode==="alerts"&&<Panel title="Alertas automáticas de proveedores" subtitle="Se actualiza cada minuto; sin correos ni datos de clientes">
     <p className="muted">Reglas: tres fallos consecutivos de red/timeout, o al menos cinco errores entre las últimas diez operaciones. Máximo una alerta por condición y hora.</p>
     <div className="sp-admin-alert-actions">
      <div><strong>{ops.alertsPausedUntil?"Alertas silenciadas":"Alertas automáticas activas"}</strong>
       {ops.alertsPausedUntil&&<small className="muted">Reactivación automática: {time(ops.alertsPausedUntil)}</small>}
       <small className="muted">{alerts.length} alertas retenidas · los errores se siguen contabilizando</small>
      </div>
      {data?.canWriteErrors&&<div className="sp-admin-toolbar-actions">
       <button type="button" className="button subtle" disabled={actionBusy||loading} onClick={()=>setPause(!ops.alertsPausedUntil)}>{ops.alertsPausedUntil?"Reactivar alertas":"Silenciar 60 minutos"}</button>
       <button type="button" className="button subtle" onClick={clearAlerts} disabled={actionBusy||loading||!alerts.length}>{actionBusy?"Limpiando…":"Vaciar alertas"}</button>
      </div>}
     </div>
     {alerts.length?<div className="sp-admin-alert-list">
      {alerts.slice(0,12).map((a,i)=><div className="sp-admin-alert-row" key={a.at+":"+a.format+":"+i}>
       <strong>{a.format.replace(/^vpn-/,"")}</strong>
       <span>{a.type==="unresponsive"?"Posible proveedor sin respuesta":"Tasa elevada de fallos"}</span>
       <small className="muted">{time(a.at)} · {a.failures}/{a.recent} operaciones</small>
      </div>)}
     </div>:<p className="muted">No se han disparado alertas recientes.</p>}
    </Panel>}
    {mode==="system"&&<Panel title="Estado del servidor" subtitle="Medidas seguras y límites de visibilidad del contenedor Docker">
     <div className="admin-kv"><span>Worker</span><strong>{health.workerReady?"Disponible":"No disponible"}</strong></div>
     <div className="admin-kv"><span>Redis</span><strong>{health.redisReady?"Disponible":"No disponible"}</strong></div>
     <div className="admin-kv"><span>CPU web (contenedor)</span><strong>{percent(health.cpuPercent)}</strong></div>
     <div className="admin-kv"><span>RAM web (contenedor)</span><strong>{health.memoryUsedBytes===null?"No disponible":(health.memoryUsedBytes/1048576).toFixed(1)+" MiB"}{health.memoryLimitBytes?" / "+(health.memoryLimitBytes/1048576).toFixed(1)+" MiB":""}</strong></div>
     <div className="admin-kv"><span>Cola de trabajo</span><strong>Sin cola persistente</strong></div>
     <p className="muted">La CPU/RAM indicada corresponde al contenedor web, NO a toda la VPS. El uso de CPU puede aparecer tras la segunda lectura. No hay métricas de host ni cola persistente configuradas.</p>
    </Panel>}
   </div>
   {mode==="performance"&&<>
    <Panel title="Antes y después de una corrección" subtitle="Líneas base de reinicios · tasas históricas y operaciones posteriores">
     <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
      <th>Extensión / proveedor</th><th>Reinicio (UTC)</th><th>Antes</th><th>Errores nuevos</th><th>Después</th>
     </tr></thead><tbody>
      {comparison.map(x=><tr key={x.extension}><th>{x.extension}</th><td>{time(x.resetAt)}</td>
       <td>{x.beforeAttempts===null?"Sin histórico":fmt.format(x.beforeErrors)+"/"+fmt.format(x.beforeAttempts)+" · "+percent(x.beforeErrorPercent)}</td>
       <td>{fmt.format(x.afterErrors)} de {x.afterAttempts===null?"sin denominador":fmt.format(x.afterAttempts)}</td>
       <td>{percent(x.afterErrorPercent)}</td></tr>)}
      {!comparison.length&&<tr><td colSpan={5}>Reinicia los errores de un formato para iniciar una comparación.</td></tr>}
     </tbody></table></div>
     <p className="muted">La comparación utiliza un máximo de noventa días UTC (retención agregada de 93 días; el histórico anterior al despliegue no se reconstruye). Cuando faltan muestras anteriores o posteriores, no se calcula una tasa. Nunca se inventan datos históricos.</p>
    </Panel>
    <Panel title="Latencia por motor o proveedor" subtitle="Media y P95 estimado por histograma, sin almacenar solicitudes ni resultados">
     <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
      <th>Motor / proveedor</th><th>Operaciones</th><th>Con tiempo</th><th>Media</th><th>P95 (límite superior)</th>
     </tr></thead><tbody>
      {perf.map(x=><tr key={x.scope+":"+x.label}>
       <th>{x.scope==="service"?"Servicio: ":"Formato: "}{x.label}</th>
       <td>{fmt.format(x.events)}</td><td>{fmt.format(x.count)}</td>
       <td>{ms(x.meanMs)}</td><td>{ms(x.p95UpperBoundMs)}</td></tr>)}
      {!perf.length&&<tr><td colSpan={5}>Todavía no hay operaciones posteriores al despliegue de esta instrumentación.</td></tr>}
     </tbody></table></div>
     <p className="muted">P95 es un límite superior calculado por rangos, no un percentil exacto. La duración incluye la comunicación con el worker; para proveedores remotos también la descarga.</p>
    </Panel>
    <Panel title="Diagnóstico de causas" subtitle="Errores de red, agotamiento de tiempo, motor, respuesta e incompatibilidad">
     <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
      <th>Motor / proveedor</th>{Object.keys(reason).map(k=><th key={k}>{reason[k]}</th>)}
     </tr></thead><tbody>
      {perf.filter(x=>Object.values(x.categories).some(Boolean)).map(x=><tr key={x.scope+":"+x.label}>
       <th>{x.label}</th>{Object.keys(reason).map(k=><td key={k}>{fmt.format(x.categories[k]||0)}</td>)}
      </tr>)}
      {!perf.some(x=>Object.values(x.categories).some(Boolean))&&<tr><td colSpan={7}>Sin causas técnicas recientes.</td></tr>}
     </tbody></table></div>
    </Panel>
    <div className="sp-admin-charts-grid">
     <Panel title="Versiones de SP-DECODE" subtitle="Agrupadas exclusivamente cuando la aplicación envía una versión válida">
      {(ops.versions||[]).map(x=><div className="admin-kv" key={x.version}><span>{x.version==="not-provided"?"No reportada":x.version}</span><strong>{fmt.format(x.count)}</strong></div>)}
      {!ops.versions?.length&&<p className="muted">No hay datos de versión todavía.</p>}
      <p className="muted">Versiones autodeclaradas, no prueba de integridad. Las instalaciones antiguas pueden aparecer como «No reportada».</p>
     </Panel>
     <Panel title="Versiones de formatos VPN" subtitle="Identificadores de versión presentes en metadatos seguros del motor">
      {(ops.formatVersions||[]).filter(x=>x.version!=="not-provided").map(x=>
       <div className="admin-kv" key={x.format+":"+x.version}><span>{x.format} · {x.version}</span><strong>{fmt.format(x.count)}</strong></div>)}
      {!(ops.formatVersions||[]).some(x=>x.version!=="not-provided")&&
       <p className="muted">Los motores actuales no entregan metadatos de versión verificables. Se indicará «No reportada» hasta que estén disponibles.</p>}
     </Panel>
    </div>
   </>}
   {mode==="system"&&<Panel title="Historial de acciones administrativas" subtitle="Reinicios, purgas y limpieza de alertas; sin cuentas, IP ni identificadores de usuario">
    <div className="admin-table-wrap"><table className="admin-table"><thead><tr>
     <th>Fecha UTC</th><th>Acción</th><th>Ámbito</th><th>Resultado</th>
    </tr></thead><tbody>
     {(ops.actions||[]).slice(0,30).map((a,i)=><tr key={a.at+":"+i}>
      <td>{time(a.at)}</td><td>{a.action==="purge_errors"?"Purga real de errores":a.action==="clear_alerts"?"Limpieza de alertas":a.action==="pause_alerts"?"Silenciar alertas":a.action==="resume_alerts"?"Reactivar alertas":"Reinicio de indicadores"}</td><td>{a.scope==="all"?"Todos":a.format}</td><td>{a.action==="purge_errors"?fmt.format(a.removedFailures||0)+" fallos":a.action==="clear_alerts"?fmt.format(a.removedAlerts||0)+" alertas":fmt.format(a.formatsReset||0)+" formatos"}</td>
     </tr>)}
     {!ops.actions?.length&&<tr><td colSpan={4}>Sin acciones administrativas recientes.</td></tr>}
    </tbody></table></div>
   </Panel>}
  </>}
 </section>;
}
