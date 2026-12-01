/* Body of `argusBoot(cfg0, nonce0, base0, css0)` (see internal.rs): procedural.js, natives.js and
   this file share one function scope. The page runs it with no arguments (config from the
   `__ab_cfg` element); friendly frames (about:blank, srcdoc, blob:) get the function's source in an
   inline script that reads its arguments from a property of its window that the page's boot put there (see `friendly`). The script
   nonce (`nonce0`) is for the page's own scripts only; frames are given an empty one. */
/* The page's config is an inline JSON element, read once and removed (it holds a page token and the runtime's name); a friendly
   frame gets the object as an argument. Nothing here is the same in two documents: `cfg.r`, the runtime's name, is random per
   document (a window that outlives a document keeps its name, see `winNames`). */
var RAF=Reflect.apply,cry=crypto,gRV=cry.getRandomValues,FTS=Function.prototype.toString,FETCH=window.fetch,RDP=Reflect.defineProperty,RDEL=Reflect.deleteProperty;
/* `document.currentScript` is read only through the native getter: a named element (`<img name=currentScript>`) in a document whose markup is already there (a srcdoc frame) shadows the property. */
var gCS=Object.getOwnPropertyDescriptor(Document.prototype,'currentScript');
function cs(){return gCS&&gCS.get?RAF(gCS.get,document,[]):null;}
var me=cs();
/* Everything a request that carries the page token goes through is captured here, before any page script: `fetch`, and for the panel the element/DOM built-ins. */
var mkEl=Document.prototype.createElement,apC=Node.prototype.appendChild,stA=Element.prototype.setAttribute,rmE=Element.prototype.remove,AEL=EventTarget.prototype.addEventListener;
/* A friendly frame's script is made, filled and appended with these (the parent's own, captured now): a page that patched the frame realm's prototypes through `window[0]` sees an inline script with no nonce on it, whose text is the same for every frame of the document. */
var tcD=Object.getOwnPropertyDescriptor(HTMLScriptElement.prototype,'textContent')||Object.getOwnPropertyDescriptor(Node.prototype,'textContent'),tcSet=tcD&&tcD.set,gHd=Object.getOwnPropertyDescriptor(Document.prototype,'head'),gDE=Object.getOwnPropertyDescriptor(Document.prototype,'documentElement');
function dHead(d){try{return RAF(gHd.get,d,[]);}catch(e){return null;}}
function dRoot(d){try{return RAF(gDE.get,d,[]);}catch(e){return null;}}
var cfg=cfg0||{};if(!cfg0){var ce=document.getElementById('__ab_cfg');try{cfg=JSON.parse(ce.textContent)||{};}catch(e){}/* A page's MutationObserver is handed the removed node later: its text must be empty by then. */try{ce.firstChild.data='';}catch(e){}try{ce.remove();}catch(e){}}
/* A friendly frame's boot (the root hands it its config and no nonce) loads no script, registers no key handler that does, touches no service worker and hooks no frames, whatever its config says. */
var frameMode=!!cfg0&&nonce0==='';
if(frameMode){var NOK=['l','k','pn','sw','f'];for(var ni=0;ni<NOK.length;ni++)RDEL(cfg,NOK[ni]);}
/* An Argus resource is loaded from the document's own origin by an absolute URL whose normalised path is under the internal prefix: a `<base>`, a `..` or a scheme-relative URL cannot move it. */
function gdesc(o,k){for(;o;o=Object.getPrototypeOf(o)){var d=Object.getOwnPropertyDescriptor(o,k);if(d)return d;}}
var URLC=URL,RCON=Reflect.construct,uHref=gdesc(URL.prototype,'href').get,uOrg=gdesc(URL.prototype,'origin').get,uPath=gdesc(URL.prototype,'pathname').get,ORG='';
try{var gO0=gdesc(location,'origin');ORG=String(RAF(gO0.get,location,[]));}catch(e){}
function abUrl(p){try{var u=RAF(RCON,Reflect,[URLC,[p,ORG+'/']]);if(ORG==='null'||RAF(uOrg,u,[])!==ORG||RAF(uPath,u,[]).indexOf('/__adblock__/')!==0)return null;return RAF(uHref,u,[]);}catch(e){return null;}}
/* A page cached from an earlier build has no name in its config: take one. */
function rnd(){var u=new Uint8Array(11),A='abcdefghijklmnopqrstuvwxyz',AN=A+'0123456789',n;RAF(gRV,cry,[u]);
n=A.charAt(u[0]%26);for(var i=1;i<11;i++)n+=AN.charAt(u[i]%36);return n;}
if(!cfg.r)cfg.r=rnd();
var base=base0||'';
var pageUrl=cfg.u||location.href;
/* Runtime for scriptlets/snippets that have no uBO equivalent: run(kind,name,args), on the object that is the
   non-enumerable `cfg.r` property of window (random per document; the injected bundles find the name in the
   `data-r` attribute of their own <script> tag). */
var rt={};
(function(){
var NATIVE={
'log':function(a){try{console.log.apply(console,a);}catch(e){}},
'log-addEventListener':function(){try{var o=EventTarget.prototype.addEventListener;EventTarget.prototype.addEventListener=function(t,l){try{console.log('addEventListener',String(t),typeof l==='function'?l.toString():String(l));}catch(e){}return o.apply(this,arguments);};}catch(e){}}
};
for(var k in ARGUS_NATIVES){if(Object.prototype.hasOwnProperty.call(ARGUS_NATIVES,k)&&!NATIVE[k])NATIVE[k]=ARGUS_NATIVES[k];}
var reported={},pend=[],tm=null;
function report(name){if(reported[name])return;reported[name]=1;pend.push('unsupported scriptlet '+name);if(!tm)tm=setTimeout(flush,0);}
function flush(){tm=null;var u=pend;pend=[];
try{RAF(FETCH,window,[base+'/__adblock__/cc',{method:'POST',headers:{'Content-Type':'application/json','X-Adblock-Token':cfg.t||''},body:JSON.stringify({url:pageUrl.slice(0,2000),unsupported:u}),credentials:'omit',cache:'no-store'}]).catch(function(){});}catch(e){}}
rt.run=function(kind,name,args){var f=Object.prototype.hasOwnProperty.call(NATIVE,name)?NATIVE[name]:null;if(!f){report(String(name).slice(0,64));return;}try{f(args||[]);}catch(e){}};
try{Object.defineProperty(self,cfg.r,{value:rt,writable:true,configurable:true});}catch(e){}
})();
/* Sites with a privileged userscript: drop any service worker already registered for this origin (a worker can read the page's bundles and GM traffic). New registrations are refused by the proxy. */
if(cfg.sw){try{if(navigator.serviceWorker&&navigator.serviceWorker.getRegistrations){navigator.serviceWorker.getRegistrations().then(function(rs){for(var i=0;i<rs.length;i++){try{rs[i].unregister();}catch(e){}}}).catch(function(){});}}catch(e){}}
var nonce=nonce0!==undefined?nonce0:((me&&me.nonce)||'');
/* The nonce of a style we add admits styles only (`cfg.sn`, a second per-document nonce): the `<style>` stays in the page and its `.nonce` is readable. */
var snonce=cfg.sn||'';
/* A nonce on one of our script elements is wiped once it has been used: the content attribute is hidden from selectors by the browser, but `element.nonce` is not, and a removed node is still handed to a page's MutationObserver. Native setter and removeAttribute, captured now. */
var nonceD=Object.getOwnPropertyDescriptor(HTMLElement.prototype,'nonce'),nonceSet=nonceD&&nonceD.set,rmAt=Element.prototype.removeAttribute;
function unnonce(e){try{if(nonceSet)RAF(nonceSet,e,['']);}catch(x){}try{RAF(rmAt,e,['nonce']);}catch(x){}}
if(me)unnonce(me);
if(!cfg0&&me){try{me.remove();}catch(e){}}
var tt=null;
try{if(window.trustedTypes&&trustedTypes.createPolicy){tt=trustedTypes.createPolicy('adblock-proxy',{createScriptURL:function(u){if(typeof u==='string'&&ORG!==''&&ORG!=='null'&&u.indexOf(ORG+'/__adblock__/')===0)return u;throw new TypeError('adblock-proxy: refused');},createScript:function(s){return s;}});}}catch(e){}
function loadScript(path){var h=abUrl(path);if(!h)return;var s=document.createElement('script');s.async=false;s.src=tt?tt.createScriptURL(h):h;if(nonce)s.setAttribute('nonce',nonce);(document.head||document.documentElement).appendChild(s);unnonce(s);}
/* The page token (`cfg.t`) is host-bound, valid 24 h, and authorises only POST /__adblock__/panel/state (read this host's panel state) and /__adblock__/cc (report classes/ids/unsupported scriptlets for this host).
   It is sent only by the captured `fetch` above and never leaves this closure: the panel script gets a one-shot function (under a random window property named in its tag's `data-k`, deleted when it has run or failed)
   that returns `state(url)` only when called while `document.currentScript` is the very tag created here, so no other script can take it. The tag carries nothing else and is removed by the panel (or here when the load fails). */
var pl=0;
function openPanel(){
if(pl)return;pl=1;
var k=rnd(),s=RAF(mkEl,document,['script']);
function done(ok){RDEL(window,k);if(!ok){pl=0;try{RAF(rmE,s,[]);}catch(e){}}}
RDP(window,k,{value:function(){
if(cs()!==s)return;RDEL(window,k);
return{sn:snonce,state:function(u){return RAF(FETCH,window,['/__adblock__/panel/state',{method:'POST',credentials:'omit',cache:'no-store',headers:{'Content-Type':'application/json','X-Adblock-Token':cfg.t||''},body:JSON.stringify({url:String(u)})}]);}};},configurable:true});
RAF(AEL,s,['load',function(){done(true);}]);RAF(AEL,s,['error',function(){done(false);}]);
s.async=false;RAF(stA,s,['data-k',k]);
var ph=abUrl(cfg.pn);if(!ph){done(false);return;}
try{s.src=tt?tt.createScriptURL(ph):ph;}catch(e){done(false);return;}
if(nonce)RAF(stA,s,['nonce',nonce]);
try{RAF(apC,document.head||document.documentElement,[s]);unnonce(s);}catch(e){done(false);}}
/* Two dynamic stylesheets, each adopted by the document: `gen` for the generic selectors the class/id
   observer asks for (document only), `proc` for the procedural engine's token rules (document and shadow
   roots). The text is kept here, not on the sheet, so the page sees a plain CSSStyleSheet. */
var gen={s:null,t:'',el:null},proc={s:null,t:'',el:null};
function dyn(d){
if(!d.s&&window.CSSStyleSheet&&document.adoptedStyleSheets!==undefined){d.s=new CSSStyleSheet();document.adoptedStyleSheets=document.adoptedStyleSheets.concat([d.s]);}
return d.s;}
function put(d,css){
try{if(dyn(d)){d.t+=css;d.s.replaceSync(d.t);return true;}}catch(e){d.s=null;}
if(!d.el){d.el=document.createElement('style');if(snonce)d.el.setAttribute('nonce',snonce);(document.head||document.documentElement).appendChild(d.el);}
d.el.appendChild(document.createTextNode(css));return false;}
function addCss(css){put(gen,css);}
function addProcCss(css){put(proc,css);SH.fb(css);}
/* Shadow roots. Site-specific cosmetics (the page's own hide rules and the procedural engine) also apply
   inside shadow roots; generic rules never do (as in uBlock Origin and AdGuard). Only pages that have
   such rules get any of this (`cfg.h`); the rest are not touched at all.
   - Open roots (and declarative ones, setHTMLUnsafe, clonable clones) are found from `el.shadowRoot` on the
     elements a mutation observer reports; the observer is ours and lives on the document and on each root.
   - Roots made by `attachShadow` that the page keeps closed are found only by wrapping `attachShadow`: a
     Proxy over the native function with an `apply` trap and nothing else, our work after the native call.
   Everything the code does with a root goes through built-ins captured here, before any page script, and
   called with Reflect.apply, so a later patch of a prototype is never handed a root. A hook that did not
   keep a root's reference weakly would pin it; roots are held by WeakRef. */
var SH=(function(){
var api={on:false,state:function(){return{};},roots:function(){return[];},adopt:function(){},watch:function(){},qsa:function(){return[];},observe:function(){},fb:function(){}};
if(!cfg.h||!window.WeakRef||!window.WeakSet||!window.Proxy||!window.ShadowRoot||!window.MutationObserver||!Reflect||!Reflect.apply)return api;
var RA=Reflect.apply,WR=WeakRef,MO=MutationObserver,EP=Element.prototype,SRP=ShadowRoot.prototype,NP=Node.prototype;
function desc(o,n){return Object.getOwnPropertyDescriptor(o,n)||{};}
var wsHas=WeakSet.prototype.has,wsAdd=WeakSet.prototype.add,wrDeref=WR.prototype.deref,
gHost=desc(SRP,'host').get,dAS=desc(SRP,'adoptedStyleSheets'),gSR=desc(EP,'shadowRoot').get,
gType=desc(NP,'nodeType').get,gConn=desc(NP,'isConnected').get,gAdded=desc(MutationRecord.prototype,'addedNodes').get,
wmGet=WeakMap.prototype.get,wmSet=WeakMap.prototype.set,gebtD=desc(Document.prototype,'getElementsByTagName').value,
qsaF=desc(DocumentFragment.prototype,'querySelectorAll').value,gebt=desc(EP,'getElementsByTagName').value,
obs=desc(MO.prototype,'observe').value,appendC=desc(NP,'appendChild').value,
aConcat=Array.prototype.concat,aIndex=Array.prototype.indexOf,qm=window.queueMicrotask,
gLen=desc(NodeList.prototype,'length').get,gColLen=desc(HTMLCollection.prototype,'length').get,
now=Date.now,st=window.setTimeout,sheetCtor=window.CSSStyleSheet,rs=sheetCtor&&desc(sheetCtor.prototype,'replaceSync').value;
var need=[wsHas,wsAdd,wrDeref,gHost,dAS.get,dAS.set,gSR,gType,gConn,gAdded,wmGet,wmSet,qsaF,gebt,gebtD,obs,appendC,qm,gLen,gColLen,aConcat,aIndex,rs,st];
for(var n=0;n<need.length;n++){if(typeof need[n]!=='function')return api;}
var refs=[],nrefs=0,subs=[],fbEls=[],seen=new WeakSet(),states=new WeakMap(),siteSheet=null,siteTried=false;
var siteCss=cfg.sc!==undefined?cfg.sc:'';
if(cfg.sc===undefined){var se=document.getElementById('__adblock_cosmetic');if(se)siteCss=se.textContent;}
/* Per-root state (the procedural engine keeps its own in it too). */
function state(r){var s=RA(wmGet,states,[r]);if(!s){s={ft:0,fn:0,dirty:false,styled:undefined,mo:null};RA(wmSet,states,[r,s]);}return s;}
function sheets(){
var out=[],k=0;
if(sheetCtor&&document.adoptedStyleSheets!==undefined){
if(!siteTried){siteTried=true;if(siteCss){try{siteSheet=new sheetCtor();RA(rs,siteSheet,[siteCss]);}catch(e){siteSheet=null;}}}
if(siteSheet)out[k++]=siteSheet;
if(proc.s)out[k++]=proc.s;}
return out;}
/* Put our sheets on a root (not again and again: a page that keeps removing them gets 8 repairs per 10 s). */
function adopt(r){
try{var ss=sheets();
if(!ss.length)return;
var cur=RA(dAS.get,r,[]),add=[],a=0;
for(var i=0;i<ss.length;i++){if(RA(aIndex,cur,[ss[i]])<0)add[a++]=ss[i];}
if(!a)return;
var t=now(),f=state(r);
if(t-f.ft>10000){f.ft=t;f.fn=0;}
if(f.fn>=8)return;
f.fn++;
RA(dAS.set,r,[RA(aConcat,cur,[add])]);}catch(e){}}
function fallback(r){
try{if(document.adoptedStyleSheets!==undefined)return;
var s=document.createElement('style');s.textContent=siteCss+(proc.el?proc.el.textContent:'');RA(appendC,r,[s]);fbEls[fbEls.length]=new WR(s);}catch(e){}}
function live(){
var out=[],k=0,keep=[],m=0;
for(var i=0;i<nrefs;i++){var r=RA(wrDeref,refs[i],[]);if(!r)continue;keep[m++]=refs[i];try{var h=RA(gHost,r,[]);if(h&&RA(gConn,h,[]))out[k++]=r;}catch(e){}}
refs=keep;nrefs=m;return out;}
function watch1(r){RA(obs,smo,[r,{childList:true,subtree:true}]);}
function add(r){
if(!r||typeof r!=='object'||RA(wsHas,seen,[r]))return;
RA(wsAdd,seen,[r]);refs[nrefs++]=new WR(r);
adopt(r);fallback(r);
/* Frameworks set adoptedStyleSheets right after attachShadow, replacing ours: look again once the stack is empty. */
RA(qm,window,[function(){adopt(r);}]);
try{watch1(r);}catch(e){}
for(var i=0;i<subs.length;i++){try{subs[i](r);}catch(e){}}}
/* Roots from elements: the added nodes of a mutation batch (and their descendants) are looked at in slices. */
var queue=[],nq=0,qi=0,full=false,busy=false,fixAt=0,lastFix=0,curAll=null,curLen=0,curI=0;
function visit(e){try{var r=RA(gSR,e,[]);if(r)add(r);}catch(x){}}
function slice(){
busy=false;var t0=now();
try{
for(;;){
if(curAll){
while(curI<curLen){visit(curAll[curI++]);if((curI&127)===0&&now()-t0>6){busy=true;RA(st,window,[slice,16]);return;}}
curAll=null;}
if(full){full=false;queue=[];nq=0;qi=0;curAll=RA(gebtD,document,['*']);curLen=RA(gColLen,curAll,[]);curI=0;continue;}
if(qi<nq){var n=queue[qi++];visit(n);curAll=RA(gebt,n,['*']);curLen=RA(gColLen,curAll,[]);curI=0;continue;}
break;}
}catch(e){curAll=null;}
queue=[];nq=0;qi=0;}
function kick(){if(!busy){busy=true;RA(st,window,[slice,0]);}}
function repair(){fixAt=0;lastFix=now();var l=live();for(var i=0;i<l.length&&i<2000;i++)adopt(l[i]);}
var smo=new MO(function(records){
try{
var any=false;
for(var i=0;i<records.length;i++){
var list=RA(gAdded,records[i],[]),len=RA(gLen,list,[]);
for(var j=0;j<len;j++){
if(nq>=4000){full=true;break;}
var n=list[j];
if(RA(gType,n,[])===1){queue[nq++]=n;any=true;}}}
if(any)kick();
}catch(e){}
/* A component that replaced adoptedStyleSheets: look at the roots again, at most a few times a second. */
if(!fixAt){fixAt=1;RA(st,window,[repair,Math.max(0,lastFix+250-now())]);}});
RA(obs,smo,[document,{childList:true,subtree:true}]);
var scanAll=function(){full=true;kick();};
document.addEventListener('DOMContentLoaded',scanAll,{once:true});window.addEventListener('load',scanAll,{once:true});
api.on=true;
api.roots=live;
api.adopt=adopt;
api.state=state;
api.watch=function(cb){subs[subs.length]=cb;var l=live();for(var i=0;i<l.length;i++){try{cb(l[i]);}catch(e){}}};
api.qsa=function(r,sel){return RA(qsaF,r,[sel]);};
api.observe=function(o,r,opts){RA(obs,o,[r,opts]);};
api.fb=function(css){for(var i=0;i<fbEls.length;i++){var e=RA(wrDeref,fbEls[i],[]);if(e){try{RA(appendC,e,[document.createTextNode(css)]);}catch(x){}}}};
/* Closed roots made by script: the only ones that cannot be found any other way.
   Known exposure (CHANGELOG): the roots themselves only ever pass through the built-ins pinned above, but the elements inside a closed
   root are handed by the procedural engine to functions a page script that loads late can still patch (matches, querySelector(All),
   closest, parentElement, the writers of an action; `getComputedStyle` and the `textContent` getter are pinned in procedural.js), and
   `getRootNode()` on such an element gives that script the closed root. uBO and AdGuard never get there (an isolated world, and they
   do not enter closed roots), so this is exposure they do not have; it is accepted because closed mode is no security boundary and a
   script that runs first can wrap `attachShadow` itself. */
try{
var d=desc(EP,'attachShadow');
if(typeof d.value==='function'){
var px=new Proxy(d.value,{apply:function(t,th,a){var r=RA(t,th,a);try{add(r);}catch(e){}return r;}});
Object.defineProperty(EP,'attachShadow',{value:px,writable:d.writable,enumerable:d.enumerable,configurable:d.configurable});}
}catch(e){}
scanAll();
return api;})();
function procedural(items){if(!items||!items.length)return;try{argusProceduralEngine(window,{addCss:addProcCss,nonce:snonce,shadow:SH.on?SH:null}).start(items);}catch(e){}}
/* A selector the browser rejects must cost only itself, not the batch it came in. */
function validSel(s){try{document.createDocumentFragment().querySelector(s);return true;}catch(e){return false;}}
function observer(){
var seen=new Set(),inflight=new Set(),applied=new Set(),timer=null,pending=false,fails=0,retry=null;
/* Largest request body the proxy takes is 64 KiB; stay under with room for the envelope. */
var LIMIT=60000;
function fresh(){var out=[],all=document.getElementsByTagName('*'),dup=new Set();
function add(t){if(!seen.has(t)&&!inflight.has(t)&&!dup.has(t)){dup.add(t);out.push(t);}}
function scan(all){for(var i=0;i<all.length;i++){var e=all[i];if(e.classList){for(var j=0;j<e.classList.length;j++)add('c:'+e.classList[j]);}if(e.id)add('i:'+e.id);}}
scan(all);
return out;}
function batches(tokens){
var url=pageUrl.slice(0,2000),head=JSON.stringify({url:url,classes:[],ids:[]}).length,out=[],cur={c:[],i:[],t:[],n:head};
tokens.forEach(function(t){var v=t.slice(2),n=JSON.stringify(v).length+1;
if(cur.t.length&&cur.n+n>LIMIT){out.push(cur);cur={c:[],i:[],t:[],n:head};}
if(n+head>LIMIT)return;/* a single token that can never fit */
(t[0]==='c'?cur.c:cur.i).push(v);cur.t.push(t);cur.n+=n;});
if(cur.t.length)out.push(cur);return{list:out,url:url};}
function apply(sels){var add=[];sels.forEach(function(s){if(typeof s==='string'&&!applied.has(s)&&validSel(s)){applied.add(s);add.push(s);}});
if(add.length)addCss(add.join(',')+'{display:none!important}');}
function post(b,url){
b.t.forEach(function(t){inflight.add(t);});
return RAF(FETCH,window,[base+'/__adblock__/cc',{method:'POST',headers:{'Content-Type':'application/json','X-Adblock-Token':cfg.t||''},body:JSON.stringify({url:url,classes:b.c,ids:b.i}),credentials:'omit',cache:'no-store'}])
.then(function(r){if(!r.ok)throw new Error('cc '+r.status);return r.json();})
.then(function(d){b.t.forEach(function(t){inflight.delete(t);seen.add(t);});fails=0;if(d&&d.selectors)apply(d.selectors);return true;})
.catch(function(){b.t.forEach(function(t){inflight.delete(t);});return false;});}
function request(){pending=false;
var t=fresh();if(!t.length)return;
var p=batches(t);
Promise.all(p.list.map(function(b){return post(b,p.url);})).then(function(rs){
if(rs.every(Boolean))return;
/* Nothing was marked seen for the failed batches: try them again, backing off, a few times. */
if(++fails>6||retry)return;
retry=setTimeout(function(){retry=null;request();},Math.min(30000,1000*Math.pow(2,fails-1)));});}
function schedule(){if(pending)return;pending=true;fails=fails>6?0:fails;timer=setTimeout(request,200);}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',request);else request();
try{var wo={childList:true,subtree:true,attributes:true,attributeFilter:['class','id']},mo=new MutationObserver(schedule);mo.observe(document.documentElement,wo);}catch(e){}}
/* Friendly frames: about:blank, srcdoc and blob: documents are never fetched through the proxy,
   so they get this boot (cosmetics, scriptlets, runtime) by reaching them through the parent.
   Nothing here uses the script nonce: the frame's script is inline, admitted by the hash of its text (the proxy adds
   `'sha256-...'` of `frame_script` in frame.rs to the page's policy), and its per-frame arguments are an own data property of the frame's window (`ab-<name>`), put there by this realm just before the script is appended.
   Every native used below was captured at page start; the frame realm's objects are only handed to them. */
var doneDocs=new WeakSet(),reopened=new WeakSet(),winNames=new WeakMap();
var wsHas=WeakSet.prototype.has,wsAdd=WeakSet.prototype.add,wsDel=WeakSet.prototype.delete,wmGet=WeakMap.prototype.get,wmSet=WeakMap.prototype.set;
var JSS=JSON.stringify,HOP=Object.prototype.hasOwnProperty,STR=String,sIdx=String.prototype.indexOf,ttCS=tt&&tt.createScript,gEl=Document.prototype.getElementById;
var gDV=Object.getOwnPropertyDescriptor(Document.prototype,'defaultView');gDV=gDV&&gDV.get;
var gOrg=Object.getOwnPropertyDescriptor(location,'origin')||Object.getOwnPropertyDescriptor(Object.getPrototypeOf(location),'origin'),DOPEN=Document.prototype.open,DWR=Document.prototype.write,DWRL=Document.prototype.writeln,DCL=Document.prototype.close;
function ttc(c){return ttCS?RAF(ttCS,tt,[c]):c;}
/* What the frame script runs is handed over once by the bundles that make it (`rt.sl`, `rt.xs`, set by the scriptlet and extended-rule
   bundles right after this script, before any page script) and kept here: a page that reaches `rt` later changes nothing the frames get. */
var slSrc=null,xsSrc=null;
var gAt=Element.prototype.getAttribute;
function ours(){try{var c=cs();return !!c&&RAF(gAt,c,['data-r'])===cfg.r;}catch(e){return false;}}
RDP(rt,'sl',{set:function(f){if(slSrc===null&&typeof f==='function'&&ours()){try{slSrc=RAF(FTS,f,[]);}catch(e){}}},configurable:true});
RDP(rt,'xs',{set:function(x){if(xsSrc===null&&typeof x==='string'&&ours())xsSrc=x;},configurable:true});
/* The frame script's text: the same for every frame of a document, and, byte for byte, what `frame_script` in frame.rs builds (the hash in the policy is of it). */
var frameCode=null;
function frameText(){if(frameCode===null){var c="(function(a){if(a)("+RAF(FTS,argusBoot,[])+")(...a);})((function(n){var d=Object.getOwnPropertyDescriptor(self,n);if(d&&'value' in d&&Array.isArray(d.value)&&d.value.length===4){delete self[n];return d.value;}})('ab-'+Object.getOwnPropertyDescriptor(Document.prototype,'currentScript').get.call(document).getAttribute('data-r')));\n";
if(slSrc!==null)c+="(function(){var f=("+slSrc+");f(Object.getOwnPropertyDescriptor(Document.prototype,'currentScript').get.call(document).getAttribute('data-r'));})();\n";
if(xsSrc!==null)c+=xsSrc+"\n";frameCode=c;}return frameCode;}
function rname(w){var n=RAF(wmGet,winNames,[w]);if(n)return n;n=rnd();RAF(wmSet,winNames,[w,n]);return n;}
/* `w0` may be anything a page hands to `rt.frame`: it counts only if its document is a real one whose window is a real window showing it. */
function friendly(w0){
try{var d=w0.document;var w=RAF(gDV,d,[]);if(!w||w.document!==d)return;
if(RAF(wsHas,doneDocs,[d]))return;
var h=STR(w.location.href);
/* `document.open()` gives the document the URL of the page that called it: a document the page reopened is still the frame's. */
if(!(h==='about:blank'||h==='about:srcdoc'||RAF(sIdx,h,['blob:'])===0||RAF(wsHas,reopened,[d])))return;
if(!dRoot(d))return;
RAF(wsAdd,doneDocs,[d]);
var fc={};for(var k in cfg){if(RAF(HOP,cfg,[k])&&k!=='l'&&k!=='k'&&k!=='pn'&&k!=='sw'&&k!=='f')fc[k]=cfg[k];}
fc.u=pageUrl;fc.r=rname(w);
var se=RAF(gEl,document,['__adblock_cosmetic']),ge=RAF(gEl,document,['__adblock_generic']),css=css0||((se?se.textContent:'')+(ge?ge.textContent:''));
fc.sc=cfg.sc!==undefined?cfg.sc:(se?se.textContent:'');
var org='';try{org=STR(RAF(gOrg.get,location,[]));}catch(e){}
var s=RAF(mkEl,d,['script']);
RAF(stA,s,['data-r',fc.r]);
RDP(w,'ab-'+fc.r,{value:[fc,'',base||(RAF(sIdx,org,['http'])===0?org:''),css],configurable:true});
RAF(tcSet,s,[ttc(frameText())]);
try{RAF(apC,dHead(d)||dRoot(d),[s]);}finally{try{RAF(tcSet,s,[ttc('')]);RAF(rmE,s,[]);}catch(e){}RDEL(w,'ab-'+fc.r);}
/* The frame's own boot has no `f`: this (root) realm hooks the frame's realm, so frames nested at any depth are injected from here. */
if(cfg.f)hookRealm(w);}catch(e){}}
/* A friendly frame's boot gets no nonce (its script is admitted by hash) and no `f`, and its runtime has no `frame`, so the extension's content script walks on to the root's. The nonce is used by this (root) realm for the tags it makes itself (panel, `cfg.l`), as before. */
if(!(cfg0&&!cfg0.f))rt.frame=friendly;
/* Natives for `hookRealm`, captured now, before any page script. The getters installed in a frame realm call THESE (the root realm's own), never what the page left in that realm. */
var gPO=Object.getPrototypeOf,GOPD=Reflect.getOwnPropertyDescriptor,hooked=new WeakSet(),iwG=null,idG=null;
try{var P0=HTMLIFrameElement.prototype;iwG=GOPD(P0,'contentWindow').get;idG=GOPD(P0,'contentDocument').get;}catch(e){}
/* Hooks realm `w` (the page's own, or a friendly frame's): a frame reached through `contentWindow` / `contentDocument` is injected already, a document replaced on load is injected again,
   and so is one that `document.open()` emptied. The getters are Proxies over the root realm's native ones (a getter the page put there before is replaced, so what it returns never reaches `friendly`);
   `friendly` accepts only what a native getter returned. */
/* Frames already in a document the page emptied and refilled loaded before our `load` listener was back: reach them now. */
var QSA=Document.prototype.querySelectorAll;
function scanFrames(d){var l=RAF(QSA,d,['iframe']);for(var i=0;i<l.length;i++){try{friendly(RAF(iwG,l[i],[]));}catch(e){}}}
function hookRealm(w){
try{var d=w.document;
try{var P=RAF(gPO,0,[RAF(mkEl,d,['iframe'])]);
if(!RAF(wsHas,hooked,[P])){RAF(wsAdd,hooked,[P]);
RDP(P,'contentWindow',{get:new Proxy(iwG,{apply:function(t,th,a){var x=RAF(t,th,a);try{if(x)friendly(x);}catch(e){}return x;}}),configurable:true,enumerable:true});
RDP(P,'contentDocument',{get:new Proxy(idG,{apply:function(t,th,a){var x=RAF(t,th,a);try{if(x)friendly(RAF(gDV,x,[]));}catch(e){}return x;}}),configurable:true,enumerable:true});
if(w!==window){var DP=RAF(gPO,0,[RAF(gPO,0,[d])]);
RDP(DP,'open',{value:new Proxy(DOPEN,{apply:function(t,th,a){var r=RAF(t,th,a);try{RAF(wsDel,doneDocs,[th]);RAF(wsAdd,reopened,[th]);friendly(RAF(gDV,th,[]));}catch(e){}return r;}}),writable:true,configurable:true,enumerable:true});
/* `document.open()` empties the document (our style and listeners with it) and it has no root until something is written: inject once there is one (`friendly` does nothing for a document it has done). */
[['write',DWR],['writeln',DWRL],['close',DCL]].forEach(function(m){RDP(DP,m[0],{value:new Proxy(m[1],{apply:function(t,th,a){var r=RAF(t,th,a);try{friendly(RAF(gDV,th,[]));if(RAF(wsHas,reopened,[th])&&RAF(wsHas,doneDocs,[th])){RAF(wsDel,reopened,[th]);scanFrames(th);}}catch(e){}return r;}}),writable:true,configurable:true,enumerable:true});});}}}catch(e){}
/* A srcdoc / blob: frame replaces its initial document on load: do it again for the new one. */
RAF(AEL,d,['load',function(e){var t=e.target;try{if(t&&t.tagName==='IFRAME')friendly(RAF(iwG,t,[]));}catch(x){}},true]);}catch(e){}}
if(cfg.f)hookRealm(window);
/* Frames: the plain hide rules the parent carries as a <style>; the page's own tag does it for the page. */
if(css0){try{addCss(css0);}catch(e){}}
if(cfg.o)observer();
procedural(cfg.p);
if(cfg.l){for(var i=0;i<cfg.l.length;i++)loadScript(cfg.l[i]);}
if(cfg.k){var K=cfg.k;addEventListener('keydown',function(e){if(e.isTrusted&&e.altKey==!!K[0]&&e.ctrlKey==!!K[1]&&e.shiftKey==!!K[2]&&e.metaKey==!!K[3]&&e.code===K[4]){e.preventDefault();var t=window[Symbol.for('adblock.panel')];if(t)t();else openPanel();}},true);}
