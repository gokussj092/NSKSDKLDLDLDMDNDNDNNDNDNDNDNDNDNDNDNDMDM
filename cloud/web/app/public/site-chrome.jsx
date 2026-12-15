"use client";
import Link from "next/link";
import {usePathname} from "next/navigation";
import {useEffect,useRef,useState,createContext,useContext,useCallback} from "react";
import "./public.css";
import {PROMO_STRINGS,SUPPORTED_LANGS,RTL_LANGS,detectLang} from "./promo-i18n.js";

// Sitio público solo promocional: portada + privacidad/términos/soporte.
// Tienda, login y cuenta se redirigen a la portada (next.config.mjs).
const publicRoutes=new Set(["/","/privacy","/terms","/support","/status"]);
const LocaleContext=createContext({lang:"es",setLang:()=>{}});
const SessionContext=createContext({account:null,refreshAccount:async()=>{}});
export const usePublicLocale=()=>useContext(LocaleContext);
export const usePublicSession=()=>useContext(SessionContext);
function MenuIcon(){return <svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg>}
function Chevron(){return <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"><path d="m9 5 7 7-7 7"/></svg>}
function PublicChrome({children}){
 const pathname=usePathname(),[lang,setLang]=useState("es");
 const [menuOpen,setMenuOpen]=useState(false);
 const menuButton=useRef(null),sidebar=useRef(null),startTouch=useRef(null);
 useEffect(()=>{let saved;try{saved=localStorage.getItem("spdecode.site.language");}catch{}setLang(SUPPORTED_LANGS.some(l=>l.tag===saved)?saved:detectLang(navigator.languages||[navigator.language]));},[]);
 const select=useCallback(value=>{if(!SUPPORTED_LANGS.some(l=>l.tag===value))return;setLang(value);try{localStorage.setItem("spdecode.site.language",value);}catch{}},[]);
 useEffect(()=>{document.documentElement.lang=lang;document.documentElement.dir=RTL_LANGS.has(lang)?"rtl":"ltr";return()=>{document.documentElement.lang="es";document.documentElement.dir="ltr";};},[lang]);
 useEffect(()=>{setMenuOpen(false);},[pathname]);
 useEffect(()=>{if(!menuOpen)return;const before=document.body.style.overflow;document.body.style.overflow='hidden';sidebar.current?.querySelector('button,a')?.focus();const onKey=e=>{if(e.key==='Escape')setMenuOpen(false);if(e.key==='Tab'){const controls=[...sidebar.current.querySelectorAll('a,button,select')].filter(el=>!el.disabled);if(!controls.length)return;const first=controls[0],last=controls.at(-1);if(e.shiftKey&&document.activeElement===first){e.preventDefault();last.focus();}else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first.focus();}}};window.addEventListener('keydown',onKey);return()=>{document.body.style.overflow=before;window.removeEventListener('keydown',onKey);menuButton.current?.focus();};},[menuOpen]);
 useEffect(()=>{const onStart=e=>{if(e.touches.length!==1)return;const x=e.touches[0].clientX;startTouch.current={x,y:e.touches[0].clientY,open:menuOpen};};const onEnd=e=>{const s=startTouch.current;startTouch.current=null;if(!s||!e.changedTouches.length)return;const dx=e.changedTouches[0].clientX-s.x,dy=e.changedTouches[0].clientY-s.y;if(Math.abs(dy)>Math.abs(dx)||Math.abs(dx)<75)return;if(s.open&&dx<0)setMenuOpen(false);else if(!s.open&&((s.x<42&&dx>0)||(s.x>window.innerWidth-42&&dx<0)))setMenuOpen(true);};document.addEventListener('touchstart',onStart,{passive:true});document.addEventListener('touchend',onEnd,{passive:true});return()=>{document.removeEventListener('touchstart',onStart);document.removeEventListener('touchend',onEnd);};},[menuOpen]);
 const t=PROMO_STRINGS[lang]||PROMO_STRINGS.en;
 const publicLinks=[[t.home,"/"],[t.navWhat,"/#que"],[t.navFeatures,"/#funciones"],[t.navFormats,"/#formatos"],[t.navHow,"/#como"],[t.navFaq,"/#faq"],[t.navSupport,"/support"]];
 return <LocaleContext.Provider value={{lang,setLang:select}}><SessionContext.Provider value={{account:null,refreshAccount:async()=>{}}}>
  <div className="sp-public-frame">
   <header className="sp-public-header"><div className="sp-container sp-header-row sp-header-modern">
    <div className="sp-header-leading"><button ref={menuButton} type="button" className="sp-menu-button" onClick={()=>setMenuOpen(true)} aria-label={t.menu} aria-expanded={menuOpen} aria-controls="sp-site-drawer"><MenuIcon/></button>
     <Link className="sp-logo" href="/" aria-label="SP-DECODE"><img src="/icon.svg" alt="" width="43" height="43"/><span><strong>SP-DECODE</strong><small>{t.tagline}</small></span></Link></div>
    <div className="sp-header-actions">
     <label className="sp-language"><span>{t.language}</span><select aria-label={t.language} value={lang} onChange={e=>select(e.target.value)}>{SUPPORTED_LANGS.map(l=><option key={l.tag} value={l.tag}>{l.name}</option>)}</select></label>
    </div>
   </div></header>
   {menuOpen&&<div className="sp-drawer-layer"><button className="sp-drawer-scrim" type="button" aria-label={t.close} onClick={()=>setMenuOpen(false)}/><aside id="sp-site-drawer" ref={sidebar} className="sp-site-drawer" role="dialog" aria-modal="true" aria-label={t.menu}>
    <div className="sp-drawer-top"><Link href="/" className="sp-drawer-brand"><img src="/icon.svg" width="36" height="36" alt=""/><strong>SP-DECODE</strong></Link><button type="button" className="sp-drawer-close" aria-label={t.close} onClick={()=>setMenuOpen(false)}>×</button></div>
    <nav className="sp-drawer-nav" aria-label={t.home}><span>SP-DECODE</span>{publicLinks.map(([label,href])=><Link key={href} className={pathname===href?'active':''} href={href}>{label}<Chevron/></Link>)}</nav>
    <div className="sp-drawer-bottom"><Link href="/privacy">{t.privacy}</Link><Link href="/terms">{t.terms}</Link><p>SP-DECODE · Ghost Developer</p></div>
   </aside></div>}
   {children}
   <footer className="sp-public-footer"><div className="sp-container sp-footer-grid"><div className="sp-footer-brand"><img src="/icon.svg" width="35" height="35" alt=""/><strong>SP-DECODE</strong><p>{t.official}</p><small>{t.credit}</small></div><nav aria-label="Legal"><Link href="/privacy">{t.privacy}</Link><Link href="/terms">{t.terms}</Link><Link href="/support">{t.support}</Link></nav></div><div className="sp-container sp-footer-bottom">© {new Date().getFullYear()} SP-DECODE · Ghost Developer</div></footer>
  </div>
 </SessionContext.Provider></LocaleContext.Provider>;
}
const legacyLinks=[["Inicio","/"],["Términos","/terms"],["Privacidad","/privacy"],["Estado","/status"]];
function LegacyChrome({children}){return <>
 <header className="header"><div className="shell head-inner">
  <Link className="brand" href="/" aria-label="SP-DECODE Cloud, inicio"><span className="brand-mark" aria-hidden="true">SP</span><span>SP-DECODE <span className="brand-secondary">Cloud</span></span></Link>
  <nav className="nav" aria-label="Navegación principal">{legacyLinks.map(([label,href])=><Link key={href} href={href}>{label}</Link>)}</nav>
 </div></header>
 {children}
 <footer className="footer"><div className="shell footer-layout">
  <div><div className="footer-brand">SP-DECODE Cloud</div><p>Infraestructura en desarrollo. El descifrado se ejecutará exclusivamente en el servidor.</p><span className="muted">Desarrollado por Ghost Developer.</span><p><a href="mailto:soporte@spdecode.xyz">soporte@spdecode.xyz</a></p></div>
  <div className="footer-links"><Link href="/terms">Términos</Link><Link href="/privacy">Privacidad</Link><Link href="/status">Estado</Link><Link href="https://panel.spdecode.xyz/admin/login">Administración</Link></div>
 </div><div className="shell footer-last">SP-DECODE Cloud · Plataforma Android · Sin descifrado desde el navegador</div></footer>
 </>;}
function AdminChrome({children,path}){
 const isLogin=path==="/admin/login";
 return <div className="sp-admin-frame">
  <header className="sp-admin-topbar">
   <div className="sp-admin-topbar-inner">
    <Link className="sp-admin-brand" href={isLogin?"/":"/admin"} aria-label="SP-DECODE Administración">
     <img src="/icon.svg" width="43" height="43" alt=""/>
     <span><strong>SP-DECODE</strong><small>Administración Cloud</small></span>
    </Link>
    <span className="sp-admin-topbar-label">{isLogin?"Acceso restringido":"Consola privada"}</span>
   </div>
  </header>
  {children}
  <footer className="sp-admin-footer">
   <span>SP-DECODE · Ghost Developer</span>
   <nav aria-label="Documentos legales"><Link href="/privacy">Privacidad</Link><Link href="/terms">Términos</Link><Link href="/support">Soporte</Link></nav>
  </footer>
 </div>;
}
export default function SiteChrome({children}){
 const pathname=usePathname();
 if(pathname?.startsWith("/admin"))return <AdminChrome path={pathname}>{children}</AdminChrome>;
 return publicRoutes.has(pathname)?<PublicChrome>{children}</PublicChrome>:<LegacyChrome>{children}</LegacyChrome>;
}
