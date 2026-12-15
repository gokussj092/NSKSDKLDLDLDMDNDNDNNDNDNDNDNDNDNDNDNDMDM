import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
const read=path=>readFileSync(new URL("../"+path,import.meta.url),"utf8");

// Regresión: el botón blanco de Google Play se veía blanco sobre blanco.
// promo.css declaraba .sp-promo-play{color:#000}, pero public.css declara
// .sp-public-frame a{color:inherit} con mayor especificidad (0,1,1 > 0,1,0),
// así que el texto heredaba el #f7f7f7 de .sp-promo sobre fondo #fff.
// Este test simula la cascada real (especificidad + !important + orden de
// carga globals -> public -> promo) sobre la cadena de ancestros real:
// body > div.sp-public-frame > main.sp-promo > a.sp-promo-play
const CHAIN=[
 {tag:"body",classes:[]},
 {tag:"div",classes:["sp-public-frame"]},
 {tag:"main",classes:["sp-promo"]},
 {tag:"a",classes:["sp-promo-play"]},
];
function parseRules(){
 const rules=[];let order=0;
 for(const file of ["app/globals.css","app/public/public.css","app/public/promo.css"]){
  const css=read(file).replace(/\/\*[\s\S]*?\*\//g,"");
  for(const match of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)){
   const declarations=[];
   for(const part of match[2].split(";")){
    const colon=part.indexOf(":");
    if(colon<0)continue;
    const property=part.slice(0,colon).trim().toLowerCase();
    let value=part.slice(colon+1).trim().toLowerCase();
    const important=value.endsWith("!important");
    if(important)value=value.slice(0,-"!important".length).trim();
    declarations.push({property,value,important,order:order++});
   }
   for(const selector of match[1].split(","))rules.push({selector:selector.trim(),declarations});
  }
 }
 return rules;
}
function compounds(selector){
 // Solo selectores de estado base con combinadores descendiente/hijo;
 // pseudo-clases (:hover, :has, :is...), atributos y hermanos no aplican
 // al estado base del botón.
 if(/[:[\]+~()]/.test(selector))return null;
 const parts=selector.replace(/\s*>\s*/g," > ").trim().split(/\s+/);
 const parsed=[];let combinator=" ";
 for(const part of parts){
  if(part===">"){combinator=">";continue;}
  const tag=(part.match(/^[a-z][a-z0-9-]*/i)||[null])[0];
  const classes=[...part.matchAll(/\.([a-z0-9-_]+)/gi)].map(m=>m[1]);
  const ids=[...part.matchAll(/#([a-z0-9-_]+)/gi)].map(m=>m[1]);
  if(part.replace(/^[a-z][a-z0-9-]*/i,"").replace(/[.#][a-z0-9-_]+/gi,"")!=="")return null;
  parsed.push({tag:tag&&tag.toLowerCase(),classes,ids,combinator});
  combinator=" ";
 }
 return parsed.length?parsed:null;
}
function matchesCompound(element,compound){
 if(compound.tag&&compound.tag!==element.tag)return false;
 return compound.classes.every(name=>element.classes.includes(name));
}
function matches(selector,elementIndex){
 const parsed=compounds(selector);
 if(!parsed)return null;
 let index=elementIndex;
 for(let i=parsed.length-1;i>=0;i--){
  if(i===parsed.length-1){
   if(!matchesCompound(CHAIN[index],parsed[i]))return null;
  }else if(parsed[i+1].combinator===">"){
   index-=1;
   if(index<0||!matchesCompound(CHAIN[index],parsed[i]))return null;
  }else{
   let found=-1;
   for(let j=index-1;j>=0;j--)if(matchesCompound(CHAIN[j],parsed[i])){found=j;break;}
   if(found<0)return null;
   index=found;
  }
 }
 return [
  parsed.reduce((sum,c)=>sum+c.ids.length,0),
  parsed.reduce((sum,c)=>sum+c.classes.length,0),
  parsed.reduce((sum,c)=>sum+(c.tag?1:0),0),
 ];
}
function winningValue(rules,elementIndex,properties,extract){
 let winner=null;
 for(const rule of rules){
  const specificity=matches(rule.selector,elementIndex);
  if(!specificity)continue;
  for(const declaration of rule.declarations){
   if(!properties.includes(declaration.property))continue;
   const value=extract(declaration);
   if(value===null)continue;
   const candidate={value,important:declaration.important,specificity,order:declaration.order,selector:rule.selector};
   const beats=other=>{
    if(candidate.important!==other.important)return candidate.important;
    for(let i=0;i<3;i++)if(candidate.specificity[i]!==other.specificity[i])return candidate.specificity[i]>other.specificity[i];
    return candidate.order>other.order;
   };
   if(!winner||beats(winner))winner=candidate;
  }
 }
 return winner;
}
function effectiveColor(rules,elementIndex){
 const winner=winningValue(rules,elementIndex,["color"],d=>d.value);
 if(!winner||["inherit","unset","currentcolor"].includes(winner.value)){
  return elementIndex===0?{value:"#000",selector:"(default)"}:effectiveColor(rules,elementIndex-1);
 }
 return winner;
}
function effectiveBackground(rules,elementIndex){
 const winner=winningValue(rules,elementIndex,["background","background-color"],d=>{
  if(d.property==="background-color")return d.value;
  const hex=d.value.match(/#[0-9a-f]{3,8}\b/);
  return hex?hex[0]:(d.value==="transparent"?"transparent":null);
 });
 if(!winner||winner.value==="transparent"){
  return elementIndex===0?{value:"#fff",selector:"(default)"}:effectiveBackground(rules,elementIndex-1);
 }
 return winner;
}
function rgb(value){
 const named={black:"#000000",white:"#ffffff"};
 const hex=(named[value]||value).replace("#","");
 const full=hex.length===3?[...hex].map(ch=>ch+ch).join(""):hex.slice(0,6);
 assert.match(full,/^[0-9a-f]{6}$/,"color no soportado por el test: "+value);
 return [0,2,4].map(i=>parseInt(full.slice(i,i+2),16));
}
function contrastRatio(foreground,background){
 const luminance=value=>rgb(value)
  .map(channel=>{const c=channel/255;return c<=0.03928?c/12.92:((c+0.055)/1.055)**2.4;})
  .reduce((sum,c,i)=>sum+c*[0.2126,0.7152,0.0722][i],0);
 const [light,dark]=[luminance(foreground),luminance(background)].sort((a,b)=>b-a);
 return (light+0.05)/(dark+0.05);
}

test("promo Google Play button text is black on white with AAA contrast",()=>{
 const promo=read("app/public/promo.jsx");
 assert.match(promo,/<main[^>]*className="sp-promo"/);
 assert.match(promo,/<a className="sp-promo-play"/);
 const rules=parseRules();
 const text=effectiveColor(rules,CHAIN.length-1);
 const background=effectiveBackground(rules,CHAIN.length-1);
 assert.deepEqual(rgb(text.value),[0,0,0],
  `texto del botón Play debe ser negro, gana ${text.selector} con ${text.value}`);
 assert.deepEqual(rgb(background.value),[255,255,255],
  `fondo del botón Play debe ser blanco, gana ${background.selector} con ${background.value}`);
 const ratio=contrastRatio(text.value,background.value);
 assert.ok(ratio>=7,`contraste botón Play ${ratio.toFixed(2)}:1, mínimo AAA 7:1`);
});
