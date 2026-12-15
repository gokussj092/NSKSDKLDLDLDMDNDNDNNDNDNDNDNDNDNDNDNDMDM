import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync,existsSync,statSync} from "node:fs";
const root=new URL("../",import.meta.url);
const read=p=>readFileSync(new URL(p,root),"utf8");
test("public landing is promotional only: no login, store or purchases",()=>{
 const page=read("app/page.jsx");
 const promo=read("app/public/promo.jsx");
 const chrome=read("app/public/site-chrome.jsx");
 const config=read("next.config.mjs");
 assert.match(page,/Promo/);
 assert.match(promo,/play\.google\.com\/store\/apps\/details\?id=com\.ghostdeveloper\.spdecode/);
 assert.doesNotMatch(promo,/endpoint|Play Integrity|private worker|admin\/login|href="\/(store|login|credits)"/i);
 assert.match(chrome,/publicRoutes=new Set\(\["\/","\/privacy","\/terms","\/support","\/status"\]\)/);
 const isolated=chrome.slice(chrome.indexOf("function PublicChrome"),chrome.indexOf("function LegacyChrome"));
 assert.doesNotMatch(isolated,/panel\.spdecode\.xyz|\/admin|\/api\/|\/store|\/login|signIn/);
 for(const route of ['"/login"','"/store"','"/credits"','"/account"','"/orders"','"/receipts"','"/products"'])
  assert.ok(config.includes(route),route+" redirect");
 assert.match(config,/destination:"\/#funciones"/);
});
test("official icon geometry remains identical to original Android launcher",()=>{
 const icon=read("app/icon.svg"),launcher=read("../../android/app/src/main/res/mipmap-anydpi/ic_launcher.xml");
 for(const shape of ["M12,2 L21,5 L21,11.5","M12,4.4 L18.8,6.8","M9.4,11.8 L11.2,13.6"])assert.ok(icon.includes(shape),shape);
 assert.match(launcher,/@drawable\/ic_launcher_foreground/);
});
test("social image and favicon metadata are configured",()=>{
 const root=read("app/layout.jsx");
 const og=read("app/opengraph-image.jsx");
 assert.match(root,/\/icon.svg/);
 assert.match(root,/summary_large_image/);
 assert.match(root,/\/opengraph-image/);
 assert.match(og,/ImageResponse/);
 assert.match(og,/1200,height:630/);
});
test("promo ES and EN complete and legal pages remain available",()=>{
 const i18n=read("app/public/promo-i18n.js"),legal=read("app/public/legal.jsx");
 assert.match(i18n,/Your configurations,/);
 assert.match(i18n,/Tus configuraciones,/);
 assert.match(legal,/Política de privacidad de SP-DECODE/);
 assert.match(legal,/SP-DECODE Privacy Policy/);
 assert.match(legal,/November 10, 2026/);
 for(const page of ["app/privacy/page.jsx","app/terms/page.jsx","app/support/page.jsx"])
  assert.match(read(page),/PublicLegal/);
});

test("public header hides legal links while the footer retains privacy, terms and support",()=>{
 const chrome=read("app/public/site-chrome.jsx");
 const header=chrome.slice(chrome.indexOf('<header className="sp-public-header">'),chrome.indexOf('</header>')+9);
 const footer=chrome.slice(chrome.indexOf('<footer className="sp-public-footer">'),chrome.indexOf('</footer>')+9);
 for(const path of ["/privacy","/terms","/support"]){
  assert.ok(!header.includes('href="'+path+'"'),"header exposes "+path);
  assert.ok(footer.includes('href="'+path+'"'),"footer missing "+path);
 }
 assert.ok(!header.includes('className="sp-nav"'));
 assert.ok(header.includes('className="sp-logo"'));
 assert.ok(header.includes('className="sp-language"'));
});

test("Google Play button uses the real Play icon and links to the listing",()=>{
 const promo=read("app/public/promo.jsx");
 assert.doesNotMatch(promo,/github\.com|\/releases|Próximamente|Coming soon/i);
 assert.match(promo,/#00d2ff/);
 assert.match(promo,/#ffe900/);
 assert.match(promo,/#ff3a44/);
 assert.match(promo,/#00f076/);
 assert.match(promo,/target="_blank" rel="noopener noreferrer"/);
});

test("legal documents have accessible navigation, section anchors, a bilingual reader and print stylesheet",()=>{
 const legal=read("app/public/legal.jsx"),css=read("app/public/public.css");
 for(const expected of [
  'sp-legal-breadcrumb','sp-legal-doc-tabs','sp-legal-sidebar',
  'sp-legal-toc','sp-legal-content','sp-legal-section-number',
  'sp-legal-contact','sp-legal-print','window.print()',
  'aria-labelledby','aria-current','sp-legal-hero',
 ])assert.ok(legal.includes(expected),expected);
 for(const expected of [
  '.sp-legal-layout','.sp-legal-toc','.sp-legal-card:target',
  '@media(max-width:850px)','@media print'
 ])assert.ok(css.includes(expected),expected);
 assert.match(legal,/Política de privacidad de SP-DECODE/);
 assert.match(legal,/SP-DECODE Privacy Policy/);
 assert.doesNotMatch(legal,/borrador|provisional|suscripci[oó]n|publicidad|\bdraft\b|\bsubscription\b|\badvertising\b/i);
});
