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
/* Multi-view charts (own SVG, no chart library). Every metric card carries
   its own view selector; axes always scale to a rounded maximum above the
   tallest value so no bar/line ever leaves the plot area. AMOLED palette:
   white, greys and dark red only. */
const VIEW_LABELS={
 es:{line:"Líneas",area:"Área",bars:"Barras",stacked:"Barras apiladas",donut:"Dona",
  hbars:"Barras",columns:"Columnas",table:"Tabla"},
 en:{line:"Lines",area:"Area",bars:"Bars",stacked:"Stacked bars",donut:"Donut",
  hbars:"Bars",columns:"Columns",table:"Table"}
};
const viewOptions=(locale,ids)=>ids.map(id=>[id,VIEW_LABELS[locale==="en"?"en":"es"][id]]);
const DONUT_COLORS=["#f7f7f7","#991b1b","#a3a3a3","#7f1d1d","#d4d4d4","#525252",
 "#b91c1c","#737373","#e5e5e5","#450a0a"];
function niceMax(value){
 if(!(value>0))return 1;
 const pow=10**Math.floor(Math.log10(value)),n=value/pow;
 return (n<=1?1:n<=2?2:n<=2.5?2.5:n<=5?5:10)*pow;
}
function ViewSelector({label,value,onChange,options}){
 return <div className="sp-admin-view-selector" role="group" aria-label={label}>
  {options.map(([id,text])=><button key={id} type="button" aria-pressed={value===id}
   onClick={()=>onChange(id)}>{text}</button>)}
 </div>;
}
function ChartTotals({items}){
 return <div className="sp-admin-chart-totals">{items.map(([label,value,color])=>
  <span key={label}>{color&&<i style={{background:color}}/>}{label}: <strong>{value}</strong></span>)}
 </div>;
}
/* Time series: mode line | area | stacked (stacked with one series = bars). */
function SeriesChart({labels,series,mode,format,ariaLabel}){
 const n=labels.length,W=720,H=244,left=70,right=16,top=18,bottom=36;
 const plotW=W-left-right,plotH=H-top-bottom;
 const rawMax=mode==="stacked"
  ?Math.max(0,...labels.map((_,i)=>series.reduce((sum,x)=>sum+(x.values[i]||0),0)))
  :Math.max(0,...series.flatMap(x=>x.values));
 const max=niceMax(rawMax);
 const slot=plotW/Math.max(1,n);
 const xLine=i=>n===1?left+plotW/2:left+i*plotW/(n-1);
 const xBar=i=>left+slot*(i+.5);
 const y=v=>top+plotH-(Math.min(v,max)/max)*plotH;
 const step=Math.max(1,Math.ceil(n/9));
 const linePath=x=>x.values.map((v,i)=>(i===0?"M ":"L ")+xLine(i).toFixed(1)+" "+y(v).toFixed(1)).join(" ");
 const areaPath=x=>linePath(x)+" L "+xLine(n-1).toFixed(1)+" "+y(0)+" L "+xLine(0).toFixed(1)+" "+y(0)+" Z";
 const minWidth=Math.max(540,Math.min(1080,n*12));
 return <div className="sp-admin-chart-scroll"><div className="sp-admin-chart-inner" style={{minWidth}}>
  <svg className="sp-admin-chart-svg" viewBox={"0 0 "+W+" "+H} role="img" aria-label={ariaLabel}>
   <title>{ariaLabel}</title>
   {[0,.25,.5,.75,1].map(f=><g key={f}>
    <line x1={left} y1={y(max*f)} x2={W-right} y2={y(max*f)} stroke={f===0?"#4a4a4a":"#2c2c2c"} strokeWidth="1"/>
    <text x={left-8} y={y(max*f)+3} textAnchor="end" className="sp-admin-chart-axis">{format(max*f)}</text>
   </g>)}
   {mode==="stacked"&&labels.map((label,i)=>{
    let acc=0;const barW=Math.min(44,slot*.68);
    return <g key={label+i}>{series.map(x=>{
     const v=x.values[i]||0,yTop=y(acc+v),height=Math.max(0,y(acc)-yTop);acc+=v;
     return v>0?<rect key={x.label} x={xBar(i)-barW/2} y={yTop} width={barW} height={height}
      fill={x.color} rx="2"><title>{label} · {x.label}: {format(v)}</title></rect>:null;
    })}</g>;
   })}
   {mode!=="stacked"&&series.map(x=><g key={x.label}>
    {mode==="area"&&n>1&&<path d={areaPath(x)} fill={x.color} opacity=".16" stroke="none"/>}
    {n>1&&<path d={linePath(x)} stroke={x.color} strokeWidth="2.5" fill="none"
     strokeLinejoin="round" strokeLinecap="round"/>}
    {x.values.map((v,i)=><circle key={i} cx={xLine(i)} cy={y(v)} r={n>31?2.4:3.6} fill={x.color}>
     <title>{labels[i]} · {x.label}: {format(v)}</title></circle>)}
   </g>)}
   {labels.map((label,i)=>(i%step===0||i===n-1)&&
    <text key={label+i} x={mode==="stacked"?xBar(i):xLine(i)} y={H-12}
     textAnchor={i===0?"start":i===n-1?"end":"middle"} className="sp-admin-chart-axis">{label}</text>)}
  </svg>
 </div></div>;
}
function DonutChart({rows,format,totalLabel,ariaLabel}){
 const total=rows.reduce((sum,x)=>sum+x.value,0),r=76,c=2*Math.PI*r;
 let offset=0;
 return <div className="sp-admin-donut">
  <svg viewBox="0 0 200 200" role="img" aria-label={ariaLabel}>
   <title>{ariaLabel}</title>
   <circle cx="100" cy="100" r={r} fill="none" stroke="#262626" strokeWidth="30"/>
   {total>0&&rows.map((x,i)=>{
    const len=x.value/total*c,gap=rows.length>1?2:0;
    const seg=<circle key={x.label} cx="100" cy="100" r={r} fill="none"
     stroke={x.color||DONUT_COLORS[i%DONUT_COLORS.length]} strokeWidth="30"
     strokeDasharray={Math.max(0,len-gap)+" "+(c-Math.max(0,len-gap))}
     strokeDashoffset={-offset} transform="rotate(-90 100 100)">
     <title>{x.label}: {format(x.value)} ({total?Math.round(x.value/total*100):0} %)</title></circle>;
    offset+=len;return seg;
   })}
   <text x="100" y="98" textAnchor="middle" className="sp-admin-donut-total">{format(total)}</text>
   <text x="100" y="118" textAnchor="middle" className="sp-admin-chart-axis">{totalLabel}</text>
  </svg>
  <ul className="sp-admin-donut-legend">{rows.map((x,i)=><li key={x.label}>
   <i style={{background:x.color||DONUT_COLORS[i%DONUT_COLORS.length]}}/>
   <span>{x.label}</span><strong>{format(x.value)}</strong>
   <small>{total?(x.value/total*100).toFixed(1):"0.0"} %</small></li>)}
  </ul>
 </div>;
}
function HorizontalBars({rows,format,tone="light"}){
 const max=Math.max(1,...rows.map(x=>x.value));
 const total=rows.reduce((sum,x)=>sum+x.value,0);
 return <div className="sp-admin-ranked">{rows.map(x=>
  <div className="sp-admin-ranked-row" key={x.label}
   title={x.label+": "+format(x.value)+(total?" ("+(x.value/total*100).toFixed(1)+" %)":"")}>
   <div className="sp-admin-ranked-head"><span>{x.label}{x.detail&&<small className="muted"> · {x.detail}</small>}</span>
    <strong>{format(x.value)}{total?<small className="muted"> · {(x.value/total*100).toFixed(1)} %</small>:null}</strong></div>
   <div className="sp-admin-ranked-track"><span className={"sp-admin-tone-"+tone}
    style={{width:(x.value/max*100)+"%"}}/></div>
  </div>)}
 </div>;
}
function ColumnsChart({rows,format,tone="light",ariaLabel}){
 const W=Math.max(560,rows.length*78),H=268,left=52,right=12,top=24,bottom=72;
 const plotW=W-left-right,plotH=H-top-bottom,slot=plotW/Math.max(1,rows.length);
 const max=niceMax(Math.max(0,...rows.map(x=>x.value)));
 const y=v=>top+plotH-(Math.min(v,max)/max)*plotH;
 const fill=tone==="error"?"#991b1b":tone==="warning"?"#737373":"#e5e5e5";
 return <div className="sp-admin-chart-scroll"><div className="sp-admin-chart-inner" style={{minWidth:W}}>
  <svg className="sp-admin-chart-svg" viewBox={"0 0 "+W+" "+H} role="img" aria-label={ariaLabel}>
   <title>{ariaLabel}</title>
   {[0,.25,.5,.75,1].map(f=><g key={f}>
    <line x1={left} y1={y(max*f)} x2={W-right} y2={y(max*f)} stroke={f===0?"#4a4a4a":"#2c2c2c"} strokeWidth="1"/>
    <text x={left-8} y={y(max*f)+3} textAnchor="end" className="sp-admin-chart-axis">{format(max*f)}</text>
   </g>)}
   {rows.map((x,i)=>{
    const cx=left+slot*(i+.5),barW=Math.min(46,slot*.62);
    const short=x.label.length>20?x.label.slice(0,19)+"…":x.label;
    return <g key={x.label}>
     <rect x={cx-barW/2} y={y(x.value)} width={barW} height={Math.max(0,y(0)-y(x.value))}
      fill={x.color||fill} rx="3"><title>{x.label}: {format(x.value)}</title></rect>
     <text x={cx} y={y(x.value)-6} textAnchor="middle" className="sp-admin-chart-value">{format(x.value)}</text>
     <text x={cx} y={H-bottom+16} textAnchor="end" className="sp-admin-chart-axis"
      transform={"rotate(-28 "+cx+" "+(H-bottom+16)+")"}>{short}</text>
    </g>;
   })}
  </svg>
 </div></div>;
}
function ShareTable({rows,format,labelHeader,valueHeader,locale}){
 const total=rows.reduce((sum,x)=>sum+x.value,0);
 return <div className="admin-table-wrap"><table className="admin-table sp-admin-share-table">
  <thead><tr><th>{labelHeader}</th><th>{valueHeader}</th><th>{locale==="en"?"Share":"% del total"}</th></tr></thead>
  <tbody>{rows.map(x=><tr key={x.label}><th scope="row">{x.label}</th>
   <td>{format(x.value)}</td><td>{total?(x.value/total*100).toFixed(1):"0.0"} %</td></tr>)}
  </tbody></table></div>;
}
function DailyActivity({days}){
 const {locale,t}=useAdminI18n();const number=useNumber();
 const [view,setView]=useState("line");
 const series=[
  {label:t("report.correct"),color:"#f7f7f7",values:days.map(d=>d.successfulDecodes)},
  {label:t("report.failed"),color:"#b91c1c",values:days.map(d=>d.failedDecodes)},
  {label:t("report.warnings"),color:"#8a8a8a",values:days.map(d=>d.warnings||0)}
 ];
 const totals=series.map(x=>x.values.reduce((a,b)=>a+b,0));
 const total=totals.reduce((a,b)=>a+b,0);
 const format=v=>number.format(Math.round(v));
 return <section className="admin-card admin-report-card">
  <div className="sp-admin-section-heading"><div><h2>{t("report.dailyTitle")}</h2>
   <p className="muted">{t("report.dailySubtitle")}</p></div>
   <ViewSelector label={t("report.dailyTitle")} value={view} onChange={setView}
    options={viewOptions(locale,["line","area","stacked","donut"])}/></div>
  <ChartTotals items={[
   [locale==="en"?"Total requests":"Peticiones totales",format(total)],
   [series[0].label,format(totals[0]),series[0].color],
   [series[1].label,format(totals[1]),series[1].color],
   [series[2].label,format(totals[2]),series[2].color],
   [locale==="en"?"Daily average":"Promedio diario",days.length?format(total/days.length):"0"]]}/>
  {total===0?<p className="muted">{locale==="en"?"No decryptions recorded in this interval yet.":"Todavía no hay descifrados registrados durante este intervalo."}</p>
   :view==="donut"
    ?<DonutChart format={format} totalLabel={t("report.operations")}
      ariaLabel={t("report.dailyTitle")}
      rows={series.map((x,i)=>({label:x.label,value:totals[i],color:x.color}))}/>
    :<SeriesChart labels={days.map(d=>d.date.slice(5))} series={series}
      mode={view} format={format} ariaLabel={t("report.dailyTitle")}/>}
 </section>;
}
function ConsumptionCard({days}){
 const {locale}=useAdminI18n();const number=useNumber();
 const [view,setView]=useState("area");
 const values=days.map(d=>d.inputBytes||0);
 const total=values.reduce((a,b)=>a+b,0);
 const peak=days.reduce((best,d)=>(d.inputBytes||0)>(best?.inputBytes||0)?d:best,null);
 const format=v=>size(Math.round(v),number);
 const title=locale==="en"?"Input consumption per day":"Consumo de entrada por día";
 return <section className="admin-card admin-report-card">
  <div className="sp-admin-section-heading"><div><h2>{title}</h2>
   <p className="muted">{locale==="en"?"Bytes processed · UTC":"Bytes procesados · UTC"}</p></div>
   <ViewSelector label={title} value={view} onChange={setView}
    options={viewOptions(locale,["line","area","bars"])}/></div>
  <ChartTotals items={[
   [locale==="en"?"Total":"Total",format(total)],
   [locale==="en"?"Daily average":"Promedio diario",days.length?format(total/days.length):format(0)],
   [locale==="en"?"Peak day":"Día máximo",peak?peak.date+" · "+format(peak.inputBytes||0):"—"]]}/>
  {total===0?<p className="muted">{locale==="en"?"No input bytes recorded in this interval yet.":"Todavía no hay bytes de entrada registrados durante este intervalo."}</p>
   :<SeriesChart labels={days.map(d=>d.date.slice(5))}
     series={[{label:title,color:"#f7f7f7",values}]}
     mode={view==="bars"?"stacked":view} format={format} ariaLabel={title}/>}
 </section>;
}
function HourlyActivity({hours}){
 const {locale,t}=useAdminI18n();const number=useNumber();
 const [view,setView]=useState("bars");
 const series=[
  {label:t("report.correct"),color:"#f7f7f7",values:hours.map(h=>h.successfulDecodes)},
  {label:t("report.failed"),color:"#b91c1c",values:hours.map(h=>h.failedDecodes)}
 ];
 const totals=series.map(x=>x.values.reduce((a,b)=>a+b,0));
 const total=totals.reduce((a,b)=>a+b,0);
 const format=v=>number.format(Math.round(v));
 return <section className="admin-card admin-report-card">
  <div className="sp-admin-section-heading"><div><h2>{t("report.hourlyTitle")}</h2>
   <p className="muted">{t("report.hourlySubtitle")}</p></div>
   <ViewSelector label={t("report.hourlyTitle")} value={view} onChange={setView}
    options={viewOptions(locale,["bars","line","area"])}/></div>
  <ChartTotals items={[
   [locale==="en"?"Total (48 h)":"Total (48 h)",format(total)],
   [series[0].label,format(totals[0]),series[0].color],
   [series[1].label,format(totals[1]),series[1].color]]}/>
  {total===0?<p className="muted">{locale==="en"?"The chart will appear once new operations are recorded by the hourly counter.":"La gráfica aparecerá cuando se registren nuevas operaciones con el contador horario."}</p>
   :<SeriesChart labels={hours.map(h=>h.hour.slice(5,10)+" "+h.hour.slice(11,13)+"h")}
     series={series} mode={view==="bars"?"stacked":view} format={format}
     ariaLabel={t("report.hourlyTitle")}/>}
  <small className="muted">{locale==="en"?"Hourly detail covers the last 48 hours; daily aggregates are retained for 93 days. Figures from before this telemetry was deployed are not reconstructed.":"El detalle horario cubre las últimas 48 horas; los agregados diarios se conservan 93 días. Las cifras anteriores al despliegue de esta telemetría no se reconstruyen."}</small>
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
function RankedBars({title,subtitle,rows,empty,tone="light"}) {
 const {locale}=useAdminI18n();const number=useNumber();
 const [view,setView]=useState("hbars");
 empty=empty||(locale==="en"?"Not enough data":"Sin datos suficientes");
 const top=rows.slice(0,10);
 const totalAll=rows.reduce((sum,x)=>sum+x.value,0);
 const totalTop=top.reduce((sum,x)=>sum+x.value,0);
 const donutRows=rows.length>8
  ?[...rows.slice(0,8),{label:locale==="en"?"Others":"Otros",
     value:rows.slice(8).reduce((sum,x)=>sum+x.value,0)}]
  :top;
 const format=v=>number.format(Math.round(v));
 return <section className="admin-card admin-report-card">
  <div className="sp-admin-section-heading"><div><h2>{title}</h2><p className="muted">{subtitle}</p></div>
   <ViewSelector label={title} value={view} onChange={setView}
    options={viewOptions(locale,["hbars","columns","donut","table"])}/></div>
  {!top.length?<p className="muted">{empty}</p>:<>
   <ChartTotals items={[
    [locale==="en"?"Total":"Total",format(totalAll)],
    ["Top 10",format(totalTop)+(totalAll?" · "+(totalTop/totalAll*100).toFixed(1)+" %":"")]]}/>
   {view==="hbars"&&<HorizontalBars rows={top} format={format} tone={tone}/>}
   {view==="columns"&&<ColumnsChart rows={top} format={format} tone={tone} ariaLabel={title}/>}
   {view==="donut"&&<DonutChart rows={donutRows} format={format}
     totalLabel={locale==="en"?"total":"total"} ariaLabel={title}/>}
   {view==="table"&&<ShareTable rows={top} format={format} locale={locale}
     labelHeader={title} valueHeader={locale==="en"?"Count":"Cantidad"}/>}
  </>}
 </section>;
}
function ServiceCard({services}){
 const {locale,t}=useAdminI18n();const number=useNumber();
 const [view,setView]=useState("donut");
 const rows=channels.map(([id,nameEs,nameEn],i)=>{
  const item=services.find(x=>x.service===id)||{successfulDecodes:0,failedDecodes:0,attempts:0};
  const attempts=item.attempts??(item.successfulDecodes+item.failedDecodes);
  return {id,label:locale==="en"?nameEn:nameEs,value:attempts,item,
   color:DONUT_COLORS[i*2%DONUT_COLORS.length],
   detail:t("report.correct")+" "+number.format(item.successfulDecodes)+" · "+
    t("report.failed")+" "+number.format(item.failedDecodes)};
 });
 const total=rows.reduce((sum,x)=>sum+x.value,0);
 const format=v=>number.format(Math.round(v));
 return <section className="admin-card admin-report-card">
  <div className="sp-admin-section-heading"><div><h2>{t("report.byService")}</h2>
   <p className="muted">{locale==="en"?"Requests by channel":"Peticiones por canal"}</p></div>
   <ViewSelector label={t("report.byService")} value={view} onChange={setView}
    options={viewOptions(locale,["donut","hbars","table"])}/></div>
  <ChartTotals items={[[locale==="en"?"Total requests":"Peticiones totales",format(total)]]}/>
  {view==="donut"&&<DonutChart rows={rows} format={format}
    totalLabel={t("report.operations")} ariaLabel={t("report.byService")}/>}
  {view==="hbars"&&<HorizontalBars rows={rows} format={format}/>}
  {view==="table"&&<div className="admin-table-wrap"><table className="admin-table">
   <thead><tr><th>{t("report.service")}</th><th>{t("report.uses")}</th><th>{t("report.correct")}</th><th>{t("report.failed")}</th><th>{t("report.success")}</th></tr></thead>
   <tbody>{rows.map(row=><tr key={row.id}>
    <th scope="row">{row.label}</th><td>{number.format(row.value)}</td>
    <td>{number.format(row.item.successfulDecodes)}</td><td>{number.format(row.item.failedDecodes)}</td>
    <td><Rate success={row.item.successfulDecodes} failed={row.item.failedDecodes} attempts={row.item.attempts}/></td>
   </tr>)}</tbody>
  </table></div>}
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
  const confirm=window.prompt("OPERACIÓN IRREVERSIBLE: elimina los errores retenidos (hasta 93 días), reportes técnicos de error y alertas. Conserva éxitos, advertencias y estadísticas de instalaciones. Para confirmar escribe PURGAR_ERRORES.");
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
    {[[1,t("report.todayUtc")],[7,locale==="en"?"Week · 7 days":"Semana · 7 días"],
      [30,locale==="en"?"Month · 30 days":"Mes · 30 días"],
      [90,locale==="en"?"3 months · 90 days":"3 meses · 90 días"]].map(([value,label])=>
     <button key={value} type="button" aria-pressed={days===value}
      onClick={()=>setDays(value)}>{label}</button>)}
   </div>
   <div className="sp-admin-toolbar-actions">{view==="reports"&&canWriteErrors&&<button type="button" className="button subtle" disabled={loading||resetBusy} onClick={()=>resetErrors()}>{t("report.resetIndicator")}</button>}
    {view==="analytics"&&<button type="button" className="button subtle" disabled={!report||loading||!filteredFormats.length} onClick={()=>downloadAggregateCsv(filteredFormats,days,locale)}>{t("report.exportCsv")}</button>}
    <button type="button" className="button subtle" onClick={()=>refresh()} disabled={loading||resetBusy}>{t("report.refresh")}</button></div>
  </div>
  {view==="reports"&&canWriteErrors&&<section className="admin-card sp-admin-purge-panel" aria-label="Limpieza real de errores">
   <div><h2>{t("report.errorsAdmin")}</h2>
    <p className="muted">El reinicio por formato solo ajusta los indicadores. La purga real elimina de Redis los fallos retenidos de todos los servicios, sus incidentes y alertas, sin borrar aciertos, advertencias, instalaciones estimadas ni las configuraciones del servidor. Los nuevos errores aparecerán inmediatamente.</p>
    <small className="muted">Alcance: registros operativos de hasta 93 días. No elimina registros externos del sistema operativo, Nginx ni Docker.</small>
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
    <article className="admin-card"><span className="muted">{locale==="en"?"Operational success rate":"Tasa de éxito operativo"}</span><strong><Rate success={report.successfulDecodes} failed={report.failedDecodes} attempts={report.totalDecodes}/></strong></article>
   </div>}
   <p className="muted">Las cifras principales son solo de usuarios. El refresco interno de catálogos se muestra aparte y no entra en la tasa de error de usuario. Retención de {report.retentionDays} días. Los informes contienen métricas agregadas, no archivos ni credenciales. La tasa de éxito operativo se calcula con correctos y errores actualmente contabilizados, sin penalizar advertencias. Reiniciar por formato solo mueve la línea base; la purga real elimina los fallos retenidos. Los bytes procesados históricos y las mediciones de latencia se conservan. {locale==="en"
     ?"Month (30 days) and 3-month (90 days) windows accumulate from the deployment of the 93-day retention; earlier history is not reconstructed, so those periods fill in gradually."
     :"Los periodos de mes (30 días) y 3 meses (90 días) se acumulan desde el despliegue de la retención de 93 días; el histórico anterior no se reconstruye, así que esos periodos se llenan poco a poco."}</p>
   {(report.resets||[]).length>0&&<p className="muted">Reinicios activos por formato: {report.resets.length}. Los errores anteriores al último reinicio quedan excluidos de los indicadores actuales hasta vencer la retención.</p>}
   {view!=="reports"?<>
    <DailyActivity days={report.daily||[]}/>
    <ConsumptionCard days={report.daily||[]}/>
    <HourlyActivity hours={report.hourlyLast48||[]}/>
    <div className="sp-admin-charts-grid"><RankedBars title={t("report.topExtensions")} subtitle={locale==="en"?"Top 10 · real operations, including pre-reset results":"Top 10 · operaciones reales, incluidos los resultados previos al reinicio"} rows={rowsFor(fileFormats)}/>
     <RankedBars title={t("report.topCatalogs")} subtitle={locale==="en"?"Top 10 · requested providers and catalogs":"Top 10 · proveedores y catálogos solicitados"} rows={rowsFor(vpnFormats)}/>
     <RankedBars title={t("report.newErrorCodes")} subtitle={locale==="en"?"Only errors after the last reset":"Solo errores posteriores al último reinicio"} tone="error" rows={(report.errors||[]).map(x=>({label:errorNames[x.code]||x.code,value:x.count}))}/>
     <RankedBars title={t("report.warningCodes")} subtitle={locale==="en"?"Not infrastructure failures":"No equivalen a fallos de infraestructura"} tone="warning" rows={(report.warningCodes||[]).map(x=>({label:errorNames[x.code]||x.code,value:x.count}))}/></div>
    <ServiceCard services={services}/>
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
