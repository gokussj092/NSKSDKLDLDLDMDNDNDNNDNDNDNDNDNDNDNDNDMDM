"use client";
import {createContext,useCallback,useContext,useEffect,useMemo,useState} from "react";

/**
 * Panel language (ES/EN), stored per staff account in localStorage.
 * The preference never leaves the browser: the key is namespaced by the
 * staff id from /api/admin/access, so two staff accounts sharing one
 * browser keep independent languages. Unknown/anonymous sessions use a
 * shared slot until the principal loads, then the per-staff value wins.
 */
export const ADMIN_LOCALES=["es","en"];
export const ADMIN_LOCALE_EVENT="spdecode:admin-locale-changed";
const safeStaffId=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{1,80}$/.test(value)
  ?value:"shared";
export const adminLocaleStorageKey=staffId=>
  "spdecode-admin-locale-v1:"+safeStaffId(staffId);
export function readAdminLocale(staffId){
 try{
  const value=window.localStorage.getItem(adminLocaleStorageKey(staffId));
  return ADMIN_LOCALES.includes(value)?value:"es";
 }catch{return "es";}
}
export function writeAdminLocale(staffId,locale){
 if(!ADMIN_LOCALES.includes(locale))return;
 try{window.localStorage.setItem(adminLocaleStorageKey(staffId),locale);}catch{}
 window.dispatchEvent(new CustomEvent(ADMIN_LOCALE_EVENT,{detail:{locale,staffId:safeStaffId(staffId)}}));
}

const NAV_GROUPS={
 es:{General:"General",Infraestructura:"Infraestructura",Servicios:"Servicios",Supervisión:"Supervisión"},
 en:{General:"General",Infraestructura:"Infrastructure",Servicios:"Services",Supervisión:"Monitoring"}
};
const NAV_LINKS={
 es:{"/admin":"Resumen","/admin/analytics":"Analítica","/admin/reports":"Incidencias",
  "/admin/requests":"Solicitudes","/admin/diagnostics":"Diagnóstico",
  "/admin/system":"Estado del servidor","/admin/maintenance":"Mantenimiento",
  "/admin/cleanup":"Limpieza de caché","/admin/api-v1":"API V1 y retiro","/admin/api-v2":"API V2",
  "/admin/play":"Google Play","/admin/providers":"Proveedores VPN","/admin/exports":"Exportaciones",
  "/admin/catalog":"Catálogo VPN","/admin/notifications":"Notificaciones",
  "/admin/store":"Tienda y pagos","/admin/support":"Mensajes de soporte",
  "/admin/app-analysis":"Análisis de APK","/admin/play-testers":"Testers de Play",
  "/admin/users":"Usuarios registrados","/admin/staff":"Equipo y cargos",
  "/admin/staff-audit":"Auditoría del equipo","/admin/gifts":"Códigos de regalo",
  "/admin/observability":"Observabilidad","/admin/alerts":"Alertas",
  "/admin/performance":"Rendimiento P95","/admin/resources":"Documentación"},
 en:{"/admin":"Overview","/admin/analytics":"Analytics","/admin/reports":"Incidents",
  "/admin/requests":"Requests","/admin/diagnostics":"Diagnostics",
  "/admin/system":"Server status","/admin/maintenance":"Maintenance",
  "/admin/cleanup":"Cache cleanup","/admin/api-v1":"API V1 and retirement","/admin/api-v2":"API V2",
  "/admin/play":"Google Play","/admin/providers":"VPN providers","/admin/exports":"Exports",
  "/admin/catalog":"VPN catalog","/admin/notifications":"Notifications",
  "/admin/store":"Store and payments","/admin/support":"Support messages",
  "/admin/app-analysis":"APK analysis","/admin/play-testers":"Play testers",
  "/admin/users":"Registered users","/admin/staff":"Team and roles",
  "/admin/staff-audit":"Team audit","/admin/gifts":"Gift codes",
  "/admin/observability":"Observability","/admin/alerts":"Alerts",
  "/admin/performance":"P95 performance","/admin/resources":"Documentation"}
};

export const ADMIN_MESSAGES={
 es:{
  "common.language":"Idioma del panel","common.panel":"Panel",
  "common.cloudAdmin":"Administración Cloud","common.team":"Equipo",
  "common.adminCenter":"Centro de administración","common.adminMenu":"Menú lateral de administración",
  "common.adminSections":"Secciones administrativas","common.openMenu":"Abrir menú lateral",
  "common.closeMenu":"Cerrar menú lateral","common.close":"Cerrar menú",
  "common.unreadConversations":"{n} conversaciones sin leer","common.retry":"Reintentar",
  "common.today":"Hoy","common.days7":"7 días","common.all":"Todos","common.loading":"Cargando…",
  "support.title":"Mensajes de soporte","support.conversations":"Conversaciones",
  "support.total":"{n} en total","support.unread":"{n} sin leer","support.pendingCount":"{n} pendientes",
  "support.search":"Buscar conversación… ( / )","support.searchLabel":"Buscar conversaciones",
  "support.filter.all":"Todas","support.filter.unread":"Sin leer","support.filter.open":"Pendientes",
  "support.filter.answered":"Respondidas","support.filter.closed":"Cerradas",
  "support.filter.suspended":"Suspendidos",
  "support.status.open":"Pendiente","support.status.answered":"Respondido","support.status.closed":"Cerrado",
  "support.category.technical":"Técnico","support.category.apk":"Análisis APK",
  "support.category.payments":"Pagos","support.category.account":"Cuenta","support.category.other":"General",
  "support.priority.low":"Baja","support.priority.normal":"Normal","support.priority.high":"Alta",
  "support.loading":"Cargando conversaciones…","support.empty":"No hay conversaciones para este filtro.",
  "support.back":"← Volver a la bandeja","support.heroKicker":"ATENCIÓN AL CLIENTE",
  "support.heroTitle":"Centro de conversaciones",
  "support.heroText":"Responde y supervisa las solicitudes de soporte de forma segura.",
  "support.client":"Cliente","support.account":"Cuenta","support.conversation":"Conversación",
  "support.imageAttached":"Imagen adjunta","support.imageOpen":"Abrir imagen adjunta en tamaño completo",
  "support.imageTap":"Toca para ampliar","support.imageReady":"Imagen lista para enviar",
  "support.imageRemove":"Quitar","support.imageAttach":"Adjuntar imagen",
  "support.imageAttachTitle":"Adjuntar imagen (JPG, PNG o WebP, hasta 2 MB)",
  "support.imageInvalid":"La imagen no es válida. Usa una captura JPG, PNG o WebP, sin animación.",
  "support.imageTooLarge":"La imagen supera el límite de 2 MB y no se pudo reducir.",
  "support.imageUnreadable":"No se pudo leer la imagen. Inténtalo con otra captura.",
  "support.writeMessage":"Escribe un mensaje…","support.replyLabel":"Respuesta al cliente",
  "support.sendReply":"Enviar respuesta","support.replySent":"Respuesta enviada.",
  "support.closedNote":"Conversación cerrada. Puedes reabrirla.",
  "support.closeConversation":"Cerrar conversación","support.reopenConversation":"Reabrir conversación",
  "support.escalate":"Escalar a Ghost Developer","support.escalated":"Escalado a Ghost Developer",
  "support.save":"Guardar","support.cancel":"Cancelar","support.editTitle":"Editar título",
  "support.threadTitle":"Título del hilo","support.viewClient":"Ver cliente",
  "support.online":"En línea","support.offline":"Sin conexión",
  "support.liftSuspension":"Levantar suspensión","support.suspended":"Suspendido",
  "support.shortcuts":"Atajos: / buscar · j/k cambiar de hilo · Esc volver · C cerrar o reabrir",
  "diag.title":"Diagnóstico e instalaciones","diag.period":"Periodo de incidencias",
  "diag.loading":"Consultando eventos técnicos…","diag.loadError":"No se pudo consultar el diagnóstico.",
  "diag.invalidData":"Datos de diagnóstico no válidos.",
  "diag.activeToday":"Instalaciones activas hoy","diag.active30":"Instalaciones activas · 30 días",
  "diag.cloudEstimate":"Estimación de instalaciones Cloud","diag.notUnique":"Estimación, no personas únicas",
  "diag.currentErrors":"Errores actuales","diag.warnings":"Advertencias de compatibilidad",
  "diag.catalogErrors":"Errores descarga de catálogo","diag.manualReports":"Reportes manuales",
  "diag.detailedTitle":"Errores detallados por app","diag.detailedTotal":"Errores detallados (agregado)",
  "diag.appsAffected":"Apps afectadas","diag.topCode":"Código más frecuente","diag.topApp":"App más frecuente",
  "diag.filterSection":"Sección","diag.filterApp":"App","diag.filterKind":"Tipo",
  "diag.filterVariant":"Variante","diag.filterCode":"Código","diag.clearFilters":"Limpiar filtros",
  "diag.frequent":"Errores más frecuentes","diag.byApp":"Errores por app","diag.sample":"Muestra reciente",
  "diag.count":"Casos","diag.share":"% del total","diag.topCodeForApp":"Código principal",
  "diag.noDetailed":"Sin errores detallados registrados en este periodo.",
  "diag.noSample":"Sin muestra reciente para estos filtros.",
  "diag.catalogAggregate":"Errores de descarga de catálogo (agregado)",
  "diag.operation":"Operación","diag.stage":"Etapa","diag.code":"Código",
  "diag.versionCode":"Versión (código)","diag.failures":"Fallos",
  "diag.noCatalog":"Sin fallos de descarga registrados en este periodo.",
  "diag.recentIncidents":"Incidentes recientes","diag.state":"Estado","diag.source":"Origen",
  "diag.service":"Servicio","diag.format":"Formato","diag.operationStage":"Operación / etapa",
  "diag.versionSdk":"Versión / SDK","diag.size":"Tamaño","diag.reference":"Referencia",
  "diag.warning":"Advertencia","diag.error":"Error","diag.user":"Usuario","diag.server":"Servidor",
  "diag.other":"Otro","diag.noIncidents":"Sin incidencias registradas en este periodo.",
  "diag.obsTitle":"Observabilidad de problemas","diag.obsTop10":"Top 10 por impacto (periodo)",
  "diag.obsCause":"Causa","diag.obsRoute":"Ruta",
  "diag.obsState":"Estado del problema","diag.obsPeriod":"Casos (periodo)",
  "diag.obsTotal":"Casos (total)","diag.obsFirst":"Primera vez",
  "diag.obsLast":"Última vez","diag.obsVersions":"Versiones afectadas",
  "diag.obsSupport":"Hilos de soporte","diag.obsNoProblems":"Sin problemas registrados todavía en este periodo.",
  "diag.obsByCause":"Agrupación por causa","diag.obsSuccess":"Tasa de éxito por app y ruta",
  "diag.obsAttempts":"Intentos","diag.obsSuccessRate":"Éxito %",
  "diag.obsPartialRate":"Parcial %","diag.obsFailureRate":"Fallo %",
  "diag.obsByVersion":"Comparación por versión de la app","diag.obsVersion":"Versión",
  "diag.obsDeployments":"Antes / después de despliegue","diag.obsBefore":"Antes",
  "diag.obsAfter":"Después","diag.obsMarkDeploy":"Marcar despliegue",
  "diag.obsCommit":"Commit","diag.obsNote":"Nota interna",
  "diag.obsSave":"Guardar","diag.obsPartials":"Parciales: campos sellados por uso",
  "diag.obsField":"Campo sellado","diag.obsSealed":"Campos sellados (suma)",
  "diag.obsLive":"Vivos: origen, fallos y último éxito","diag.obsOrigin":"Origen",
  "diag.obsLastSuccess":"Último éxito","diag.obsMeanLatency":"Latencia media",
  "diag.obsAlerts":"Cola de avisos (nuevo / regresó)","diag.obsAlertType":"Tipo",
  "diag.obsDeliverAfter":"Avisar desde","diag.obsQueued":"En cola",
  "diag.obsReady":"Listo para avisar","diag.obsSafeSamples":"Muestras seguras",
  "diag.obsManage":"Gestionar problema","diag.obsProblem":"Problema",
  "diag.obsThreadId":"ID interno del hilo de soporte","diag.obsLink":"Ligar hilo",
  "diag.obsActionOk":"Guardado.","diag.obsActionError":"No se pudo guardar.",
  "diag.obsStateNew":"Nuevo","diag.obsStateReviewing":"En revisión",
  "diag.obsStateFixed":"Corregido","diag.obsStateVerified":"Verificado",
  "diag.obsStateRegressed":"Regresó","diag.obsRouteFile":"Archivo",
  "diag.obsRouteText":"Texto","diag.obsRouteCloud":"Nube",
  "diag.obsRouteLive":"Vivo","diag.obsRouteOther":"Otra",
  "report.period":"Periodo estadístico","report.todayUtc":"Hoy · UTC","report.last7":"Últimos 7 días",
  "report.refresh":"Actualizar datos","report.exportCsv":"Exportar CSV agregado",
  "report.resetIndicator":"Reiniciar indicador (sin borrar)","report.loading":"Consultando estadísticas…",
  "report.processed":"Procesamientos","report.correct":"Correctos",
  "report.errorsSinceReset":"Errores desde el reinicio","report.warnings":"Advertencias de compatibilidad",
  "report.inputProcessed":"Entrada procesada","report.dailyTitle":"Actividad de descifrado",
  "report.dailySubtitle":"Serie por día · UTC","report.hourlyTitle":"Actividad de las últimas 48 horas",
  "report.hourlySubtitle":"Intervalos horarios · UTC","report.operations":"operaciones",
  "report.byService":"Operaciones por servicio","report.service":"Servicio",
  "report.failed":"Fallidos","report.success":"Éxito",
  "report.topExtensions":"Extensiones más utilizadas","report.topCatalogs":"Catálogos Server VPN más utilizados",
  "report.newErrorCodes":"Códigos de error nuevos","report.warningCodes":"Advertencias y versiones no compatibles",
  "report.explore":"Explorar formatos y proveedores","report.searchFormat":"Buscar formato o proveedor",
  "report.sortBy":"Ordenar por","report.formatProvider":"Formato / proveedor",
  "report.uses":"Usos en el periodo","report.newErrors":"Errores nuevos",
  "report.operationalSuccess":"Éxito operativo","report.resetErrors":"Reiniciar errores",
  "report.noOperations":"Sin operaciones registradas","report.errorsAdmin":"Administración de registros de error",
  "report.purge":"Purgar errores retenidos","report.processing":"Procesando…"
 },
 en:{
  "common.language":"Panel language","common.panel":"Panel",
  "common.cloudAdmin":"Cloud administration","common.team":"Team",
  "common.adminCenter":"Administration center","common.adminMenu":"Administration side menu",
  "common.adminSections":"Administration sections","common.openMenu":"Open side menu",
  "common.closeMenu":"Close side menu","common.close":"Close menu",
  "common.unreadConversations":"{n} unread conversations","common.retry":"Retry",
  "common.today":"Today","common.days7":"7 days","common.all":"All","common.loading":"Loading…",
  "support.title":"Support messages","support.conversations":"Conversations",
  "support.total":"{n} total","support.unread":"{n} unread","support.pendingCount":"{n} pending",
  "support.search":"Search conversation… ( / )","support.searchLabel":"Search conversations",
  "support.filter.all":"All","support.filter.unread":"Unread","support.filter.open":"Pending",
  "support.filter.answered":"Answered","support.filter.closed":"Closed",
  "support.filter.suspended":"Suspended",
  "support.status.open":"Pending","support.status.answered":"Answered","support.status.closed":"Closed",
  "support.category.technical":"Technical","support.category.apk":"APK analysis",
  "support.category.payments":"Payments","support.category.account":"Account","support.category.other":"General",
  "support.priority.low":"Low","support.priority.normal":"Normal","support.priority.high":"High",
  "support.loading":"Loading conversations…","support.empty":"No conversations for this filter.",
  "support.back":"← Back to inbox","support.heroKicker":"CUSTOMER SUPPORT",
  "support.heroTitle":"Conversation center",
  "support.heroText":"Reply to and monitor support requests securely.",
  "support.client":"Customer","support.account":"Account","support.conversation":"Conversation",
  "support.imageAttached":"Attached image","support.imageOpen":"Open attached image full size",
  "support.imageTap":"Tap to enlarge","support.imageReady":"Image ready to send",
  "support.imageRemove":"Remove","support.imageAttach":"Attach image",
  "support.imageAttachTitle":"Attach image (JPG, PNG or WebP, up to 2 MB)",
  "support.imageInvalid":"The image is not valid. Use a JPG, PNG or WebP screenshot, not animated.",
  "support.imageTooLarge":"The image exceeds the 2 MB limit and could not be reduced.",
  "support.imageUnreadable":"The image could not be read. Try another screenshot.",
  "support.writeMessage":"Write a message…","support.replyLabel":"Reply to customer",
  "support.sendReply":"Send reply","support.replySent":"Reply sent.",
  "support.closedNote":"Conversation closed. You can reopen it.",
  "support.closeConversation":"Close conversation","support.reopenConversation":"Reopen conversation",
  "support.escalate":"Escalate to Ghost Developer","support.escalated":"Escalated to Ghost Developer",
  "support.save":"Save","support.cancel":"Cancel","support.editTitle":"Edit title",
  "support.threadTitle":"Thread title","support.viewClient":"View customer",
  "support.online":"Online","support.offline":"Offline",
  "support.liftSuspension":"Lift suspension","support.suspended":"Suspended",
  "support.shortcuts":"Shortcuts: / search · j/k switch thread · Esc back · C close or reopen",
  "diag.title":"Diagnostics and installations","diag.period":"Incident period",
  "diag.loading":"Loading technical events…","diag.loadError":"Diagnostics could not be loaded.",
  "diag.invalidData":"Invalid diagnostics data.",
  "diag.activeToday":"Active installations today","diag.active30":"Active installations · 30 days",
  "diag.cloudEstimate":"Cloud installation estimate","diag.notUnique":"Estimate, not unique people",
  "diag.currentErrors":"Current errors","diag.warnings":"Compatibility warnings",
  "diag.catalogErrors":"Catalog download errors","diag.manualReports":"Manual reports",
  "diag.detailedTitle":"Detailed errors by app","diag.detailedTotal":"Detailed errors (aggregate)",
  "diag.appsAffected":"Affected apps","diag.topCode":"Most frequent code","diag.topApp":"Most frequent app",
  "diag.filterSection":"Section","diag.filterApp":"App","diag.filterKind":"Type",
  "diag.filterVariant":"Variant","diag.filterCode":"Code","diag.clearFilters":"Clear filters",
  "diag.frequent":"Most frequent errors","diag.byApp":"Errors by app","diag.sample":"Recent sample",
  "diag.count":"Cases","diag.share":"% of total","diag.topCodeForApp":"Main code",
  "diag.noDetailed":"No detailed errors recorded in this period.",
  "diag.noSample":"No recent sample for these filters.",
  "diag.catalogAggregate":"Catalog download errors (aggregate)",
  "diag.operation":"Operation","diag.stage":"Stage","diag.code":"Code",
  "diag.versionCode":"Version (code)","diag.failures":"Failures",
  "diag.noCatalog":"No download failures recorded in this period.",
  "diag.recentIncidents":"Recent incidents","diag.state":"State","diag.source":"Source",
  "diag.service":"Service","diag.format":"Format","diag.operationStage":"Operation / stage",
  "diag.versionSdk":"Version / SDK","diag.size":"Size","diag.reference":"Reference",
  "diag.warning":"Warning","diag.error":"Error","diag.user":"User","diag.server":"Server",
  "diag.other":"Other","diag.noIncidents":"No incidents recorded in this period.",
  "diag.obsTitle":"Problem observability","diag.obsTop10":"Top 10 by impact (period)",
  "diag.obsCause":"Cause","diag.obsRoute":"Route",
  "diag.obsState":"Problem state","diag.obsPeriod":"Cases (period)",
  "diag.obsTotal":"Cases (total)","diag.obsFirst":"First seen",
  "diag.obsLast":"Last seen","diag.obsVersions":"Affected versions",
  "diag.obsSupport":"Support threads","diag.obsNoProblems":"No problems recorded yet in this period.",
  "diag.obsByCause":"Grouping by cause","diag.obsSuccess":"Success rate by app and route",
  "diag.obsAttempts":"Attempts","diag.obsSuccessRate":"Success %",
  "diag.obsPartialRate":"Partial %","diag.obsFailureRate":"Failure %",
  "diag.obsByVersion":"Comparison by app version","diag.obsVersion":"Version",
  "diag.obsDeployments":"Before / after deployment","diag.obsBefore":"Before",
  "diag.obsAfter":"After","diag.obsMarkDeploy":"Mark deployment",
  "diag.obsCommit":"Commit","diag.obsNote":"Internal note",
  "diag.obsSave":"Save","diag.obsPartials":"Partials: sealed fields by usage",
  "diag.obsField":"Sealed field","diag.obsSealed":"Sealed fields (sum)",
  "diag.obsLive":"Live: origin, failures and last success","diag.obsOrigin":"Origin",
  "diag.obsLastSuccess":"Last success","diag.obsMeanLatency":"Mean latency",
  "diag.obsAlerts":"Notice queue (new / regressed)","diag.obsAlertType":"Type",
  "diag.obsDeliverAfter":"Notify from","diag.obsQueued":"Queued",
  "diag.obsReady":"Ready to notify","diag.obsSafeSamples":"Safe samples",
  "diag.obsManage":"Manage problem","diag.obsProblem":"Problem",
  "diag.obsThreadId":"Internal support thread ID","diag.obsLink":"Link thread",
  "diag.obsActionOk":"Saved.","diag.obsActionError":"Could not save.",
  "diag.obsStateNew":"New","diag.obsStateReviewing":"Reviewing",
  "diag.obsStateFixed":"Fixed","diag.obsStateVerified":"Verified",
  "diag.obsStateRegressed":"Regressed","diag.obsRouteFile":"File",
  "diag.obsRouteText":"Text","diag.obsRouteCloud":"Cloud",
  "diag.obsRouteLive":"Live","diag.obsRouteOther":"Other",
  "report.period":"Statistics period","report.todayUtc":"Today · UTC","report.last7":"Last 7 days",
  "report.refresh":"Refresh data","report.exportCsv":"Export aggregate CSV",
  "report.resetIndicator":"Reset indicator (without deleting)","report.loading":"Loading statistics…",
  "report.processed":"Processed","report.correct":"Successful",
  "report.errorsSinceReset":"Errors since reset","report.warnings":"Compatibility warnings",
  "report.inputProcessed":"Input processed","report.dailyTitle":"Decryption activity",
  "report.dailySubtitle":"Daily series · UTC","report.hourlyTitle":"Activity in the last 48 hours",
  "report.hourlySubtitle":"Hourly intervals · UTC","report.operations":"operations",
  "report.byService":"Operations by service","report.service":"Service",
  "report.failed":"Failed","report.success":"Success",
  "report.topExtensions":"Most used extensions","report.topCatalogs":"Most used Server VPN catalogs",
  "report.newErrorCodes":"New error codes","report.warningCodes":"Warnings and incompatible versions",
  "report.explore":"Explore formats and providers","report.searchFormat":"Search format or provider",
  "report.sortBy":"Sort by","report.formatProvider":"Format / provider",
  "report.uses":"Uses in period","report.newErrors":"New errors",
  "report.operationalSuccess":"Operational success","report.resetErrors":"Reset errors",
  "report.noOperations":"No operations recorded","report.errorsAdmin":"Error record administration",
  "report.purge":"Purge retained errors","report.processing":"Processing…"
 }
};

export function translateAdmin(locale,key,vars){
 const text=ADMIN_MESSAGES[locale]?.[key]??ADMIN_MESSAGES.es[key]??key;
 return vars?text.replace(/\{(\w+)\}/g,(_,name)=>String(vars[name]??"")):text;
}
export const navGroupLabel=(locale,label)=>NAV_GROUPS[locale]?.[label]??label;
export const navLinkLabel=(locale,url,fallback)=>NAV_LINKS[locale]?.[url]??fallback;

const fallback={locale:"es",setLocale:()=>{},staffId:null,
 t:(key,vars)=>translateAdmin("es",key,vars),
 numberLocale:"es-MX",dateLocale:"es-MX"};
const AdminLocaleContext=createContext(fallback);

export function AdminLocaleProvider({staffId=null,children}){
 const [locale,setLocaleState]=useState("es");
 // Reload whenever the signed-in staff account becomes known/changes.
 useEffect(()=>{setLocaleState(readAdminLocale(staffId));},[staffId]);
 useEffect(()=>{
  const onEvent=event=>{
   if(event.detail?.staffId===safeStaffId(staffId)&&ADMIN_LOCALES.includes(event.detail.locale))
    setLocaleState(event.detail.locale);
  };
  const onStorage=event=>{
   if(event.key===adminLocaleStorageKey(staffId))
    setLocaleState(ADMIN_LOCALES.includes(event.newValue)?event.newValue:"es");
  };
  window.addEventListener(ADMIN_LOCALE_EVENT,onEvent);
  window.addEventListener("storage",onStorage);
  return()=>{window.removeEventListener(ADMIN_LOCALE_EVENT,onEvent);
   window.removeEventListener("storage",onStorage);};
 },[staffId]);
 const setLocale=useCallback(next=>{
  if(!ADMIN_LOCALES.includes(next))return;
  setLocaleState(next);writeAdminLocale(staffId,next);
 },[staffId]);
 const value=useMemo(()=>({locale,setLocale,staffId:safeStaffId(staffId),
  t:(key,vars)=>translateAdmin(locale,key,vars),
  numberLocale:locale==="en"?"en-US":"es-MX",
  dateLocale:locale==="en"?"en-US":"es-MX"}),[locale,setLocale,staffId]);
 return <AdminLocaleContext.Provider value={value}>{children}</AdminLocaleContext.Provider>;
}
export const useAdminI18n=()=>useContext(AdminLocaleContext);

export function AdminLocaleSelector(){
 const {locale,setLocale,t}=useAdminI18n();
 return <div className="sp-admin-locale" role="group" aria-label={t("common.language")}>
  {ADMIN_LOCALES.map(code=><button key={code} type="button" aria-pressed={locale===code}
   onClick={()=>setLocale(code)}>{code.toUpperCase()}</button>)}
 </div>;
}
