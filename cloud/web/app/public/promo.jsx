"use client";
// Página oficial promocional de SP-DECODE: solo promoción + descarga en
// Google Play. Sin iniciar sesión, sin tienda y sin compras. Iconos SVG
// reales (sin emojis), paleta AMOLED de la app, sin verde dominante.
// Textos en los 36 idiomas de la app (promo-i18n.js); el idioma se detecta
// del navegador y se puede cambiar en el selector del encabezado.
import {usePublicLocale} from "./site-chrome.jsx";
import {PROMO_STRINGS,RTL_LANGS} from "./promo-i18n.js";
import "./promo.css";

const PLAY_URL="https://play.google.com/store/apps/details?id=com.ghostdeveloper.spdecode";

const I={
 shield:<svg width="88" height="88" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg>,
 shieldSmall:<svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg>,
 star:<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M12 3l2.7 5.6 6.1.8-4.5 4.3 1.1 6.1L12 16.9 6.6 19.8l1.1-6.1L3.2 9.4l6.1-.8L12 3z"/></svg>,
 download:<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M12 4v11M7 11l5 5 5-5M4 20h16"/></svg>,
 globe:<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z"/></svg>,
 moon:<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M20 14.5A8.5 8.5 0 1 1 9.5 4a7 7 0 0 0 10.5 10.5z"/></svg>,
 tag:<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M20 12l-8 8-9-9V4h7l10 8z"/><circle cx="7.5" cy="7.5" r="1.3"/></svg>,
 eye:<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M2.5 12S6 5 12 5s9.5 7 9.5 7-3.5 7-9.5 7S2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></svg>,
 doc:<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5M10 13h5M10 17h5"/></svg>,
 grid:<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/></svg>,
 file:<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5z"/><path d="M14 3v5h5"/></svg>,
 help:<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.5A2.5 2.5 0 1 1 12 12.5V14"/><circle cx="12" cy="17" r=".8" fill="currentColor"/></svg>,
};
function PlayIcon({size=30}){
 // Icono real multicolor de Google Play.
 return <svg width={size} height={size} viewBox="0 0 512 512" aria-hidden="true">
  <path fill="#00d2ff" d="M60 20c-8 8-13 21-13 39v394c0 18 5 31 13 39l225-236L60 20z"/>
  <path fill="#ffe900" d="M354 334L285 256l69-78 83 47c24 14 24 37 0 51l-83 58z"/>
  <path fill="#ff3a44" d="M354 334L285 256 60 492c9 10 24 11 42 1l252-159z"/>
  <path fill="#00f076" d="M354 178L102 19C84 9 69 10 60 20l225 236 69-78z"/>
 </svg>;
}
function PlayButton({t}){
 return <a className="sp-promo-play" href={PLAY_URL} target="_blank" rel="noopener noreferrer">
  <PlayIcon/><span><small>{t.getItOn}</small>Google Play</span></a>;
}
const fieldIcons=[
 <svg key="server" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><rect x="4" y="4" width="16" height="7" rx="2"/><rect x="4" y="13" width="16" height="7" rx="2"/><circle cx="8" cy="7.5" r=".8" fill="currentColor"/><circle cx="8" cy="16.5" r=".8" fill="currentColor"/></svg>,
 <svg key="host" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z"/></svg>,
 <svg key="user" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/></svg>,
 <svg key="key" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4.5"/><path d="M11.5 11.5L20 3M16 7l3 3M13.5 9.5l2 2"/></svg>,
 <svg key="payload" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M12 3l9 5v8l-9 5-9-5V8l9-5z"/><path d="M3 8l9 5 9-5M12 13v8"/></svg>,
 <svg key="sni" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><path d="M2.5 12S6 5 12 5s9.5 7 9.5 7-3.5 7-9.5 7S2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></svg>,
 <svg key="dns" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M15.5 8.5l-2 5-5 2 2-5 5-2z"/></svg>,
 <svg key="port" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><path d="M9 3v6M15 3v6M6 9h12v3a6 6 0 0 1-12 0V9zM12 18v3"/></svg>,
];
const featureIcons=[
 <svg key="f1" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5z"/><path d="M14 3v5h5"/></svg>,
 <svg key="f2" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><path d="M10 14a4 4 0 0 0 6 0l3-3a4 4 0 1 0-6-6l-1.5 1.5"/><path d="M14 10a4 4 0 0 0-6 0l-3 3a4 4 0 1 0 6 6L12.5 17.5"/></svg>,
 <svg key="f3" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/></svg>,
 <svg key="f4" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>,
 <svg key="f5" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z"/></svg>,
 <svg key="f6" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><path d="M20 14.5A8.5 8.5 0 1 1 9.5 4a7 7 0 0 0 10.5 10.5z"/></svg>,
 <svg key="f7" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><path d="M20 12l-8 8-9-9V4h7l10 8z"/><circle cx="7.5" cy="7.5" r="1.3"/></svg>,
 <svg key="f8" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M18 9a6 6 0 1 0-12 0c0 6-2 7-2 7h16s-2-1-2-7"/><path d="M10 20a2.2 2.2 0 0 0 4 0"/></svg>,
 <svg key="f9" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M21 12a8 8 0 0 1-8 8H4l2-3a8 8 0 1 1 15-5z"/><path d="M8.5 11h7M8.5 14h4"/></svg>,
];
const FORMATS=[".hat",".ehi",".hc",".npv4",".tls",".ssc","vmess://","vless://","trojan://","ss://"];
const STAT_VALUES=["239","160+","36","178"];

export default function Promo(){
 const {lang}=usePublicLocale();
 const t=PROMO_STRINGS[lang]||PROMO_STRINGS.en;
 const dir=RTL_LANGS.has(lang)?"rtl":"ltr";
 return <main id="main" className="sp-promo" dir={dir} lang={lang}>
  <div className="sp-promo-wrap">
   <section className="sp-promo-hero">
    <div className="sp-promo-hero-icon">{I.shield}</div>
    <span className="sp-promo-badge">{I.star} {t.badge}</span>
    <h1>{t.h1a}<br/>{t.h1b}</h1>
    <p className="sp-promo-sub">{t.sub}</p>
    <PlayButton t={t}/>
    <p className="sp-promo-note">
     <span>{I.download} {t.noteAndroid}</span>
     <span>{I.globe} {t.noteLangs}</span>
     <span>{I.moon} {t.noteAmoled}</span>
     <span>{I.tag} {t.noteFree}</span>
    </p>
    <div className="sp-promo-stats">
     {STAT_VALUES.map((value,i)=><div key={value} className="sp-promo-stat"><b>{value}</b><span>{t.stats[i]}</span></div>)}
    </div>
   </section>

   <section id="que" className="sp-promo-section">
    <h2>{I.eye} {t.whatTitle}</h2>
    <p className="sp-promo-lead">{t.whatText}</p>
   </section>

   <section className="sp-promo-section">
    <h2>{I.doc} {t.showsTitle}</h2>
    <p className="sp-promo-lead">{t.showsLead}</p>
    <div className="sp-promo-fields">
     {t.fields.map((field,i)=><div key={field} className="sp-promo-field">{fieldIcons[i]}{field}</div>)}
    </div>
   </section>

   <section id="funciones" className="sp-promo-section">
    <h2>{I.grid} {t.featuresTitle}</h2>
    <div className="sp-promo-grid">
     {t.features.map(([title,text],i)=><article key={title} className="sp-promo-card">{featureIcons[i]}<h3>{title}</h3><p>{text}</p></article>)}
    </div>
   </section>

   <section id="formatos" className="sp-promo-section">
    <h2>{I.file} {t.formatsTitle}</h2>
    <p className="sp-promo-lead">{t.formatsLead}</p>
    <div className="sp-promo-chips">
     {FORMATS.map(format=><span key={format} className="sp-promo-chip">{format}</span>)}
     <span className="sp-promo-chip">{t.andMore}</span>
    </div>
    <p className="sp-promo-lead">{t.formatsNote}</p>
   </section>

   <section id="como" className="sp-promo-section">
    <h2>{I.download} {t.howTitle}</h2>
    <div className="sp-promo-steps">
     {t.steps.map(([title,text],i)=><article key={title} className="sp-promo-step">
      {i===0?<PlayIcon size={34}/>:i===1?featureIcons[0]:<svg width="38" height="38" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M4 12.5l5 5L20 6.5"/></svg>}
      <h3>{title}</h3><p>{text}</p></article>)}
    </div>
   </section>

   <section id="faq" className="sp-promo-section">
    <h2>{I.help} {t.faqTitle}</h2>
    <div className="sp-promo-faq">
     {t.faq.map(([question,answer])=><details key={question}><summary>{question}</summary><p>{answer}</p></details>)}
    </div>
   </section>

   <section id="soporte" className="sp-promo-cta">
    {I.shieldSmall}
    <h2>{t.ctaTitle}</h2>
    <p className="sp-promo-lead">{t.ctaText}</p>
    <PlayButton t={t}/>
    <p className="sp-promo-note"><span>{I.star} {t.ratingNote}</span></p>
   </section>
  </div>
 </main>;
}
