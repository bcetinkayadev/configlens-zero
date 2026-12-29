(() => {
'use strict';
const $=id=>document.getElementById(id), local=Array.isArray(window.auditRows);
const cat=window.catalog, ids=Object.keys(cat), levels=['high','review','unknown','pass','info'];
const words=['Yüksek','İncele','Belirsiz','Uygun','Bilgi'], names=Object.fromEntries(levels.map((s,i)=>[s,words[i]]));
const groups=[...new Set(Object.values(cat).map(x=>x[0]))];
const normalize=s=>s.toLowerCase().replace(/ı/g,'i').normalize('NFD').replace(/[\u0300-\u036f]/g,'');
const colors=['#ed655e','#ebaa39','#9380d9','#0cb392','#698ba2'];
const demoCases={
 high:{publicfw:'Ortak ağ profili kapalı.',shadow:'Kullanıcı onayı olmadan tam denetim.',volume:'Bir geniş grup ataması görüldü.'},
 review:{rdprule:'Kaynak adresi sınırsız bir RDP kuralı var.',idle:'Otomatik kilit 30 dakika.',wufail:'Son 14 günde kurulum hatası var.',disconnect:'Süre sınırı yok.',folders:'Denetim modu',quick:'Son hızlı tarama 16 gün önce.',time:'İlave grup ataması var.',search:'Son başarılı arama 8 gün önce.'},
 unknown:{backup:'Yedekleme kaydı bulunamadı.',tpm:'Donanım sağlayıcısı yanıt vermedi.',avhit:'Olay günlüğüne erişilemedi.'},
 info:{signatures:'İmzalar bir gün önce güncellendi.',smbrule:'Geniş kaynaklı açık port eşleşmesi yok.',widerule:'Geniş aralık eşleşmesi yok.',guest:'Etkin konuk hesabı görülmedi.',accounts:'Parola gereksinimi kapalı hesap yok.',remote:'Hizmet durdurulmuş.',vnc:'Bu adla hizmet görülmedi.',rusers:'Bir doğrudan üye.',logclear:'Son 30 günde eşleşme yok.',groupchange:'Son 7 günde eşleşme yok.',audit:'Son 7 günde eşleşme yok.',gpfail:'Son 7 günde eşleşme yok.',gpext:'Son 7 günde eşleşme yok.',laps:'Son 7 günde eşleşme yok.',avoff:'Son 7 günde eşleşme yok.',os:'Windows 11 • Örnek cihaz',uptime:'4 gün',domain:'AD üyesi',appctrl:'Denetim modu',install:'Son kurulum 9 gün önce.',wsus:'Kurumsal güncelleme kaynağı.',av:'Normal mod',rules:'Etkin izinler incelendi.',admins:'İki doğrudan üye.',length:'14 karakter',lock:'5 deneme',rdp:'İlke uzak bağlantıyı reddediyor.',gpover:'Sürüm farkı görülmedi.',gpoerr:'Eşleşen hata kodu yok.',rlogon:'İki atama',rdeny:'Bir atama',reboot:'Bekleyen istek yok.'}
};
function sample(improved=false){
 return ids.map(id=>{
  const level=Object.keys(demoCases).find(k=>Object.hasOwn(demoCases[k],id))||'pass';
  if(improved&&['publicfw','shadow','volume','rdprule','idle','folders','time','quick'].includes(id))return {id,level:['publicfw','folders'].includes(id)?'pass':'info',detail:({publicfw:'Ortak ağ profili etkin. Gelen bağlantılar varsayılan olarak engelleniyor.',shadow:'Kullanıcı onayıyla izleme seçili.',volume:'Geniş grup ataması görülmedi.',rdprule:'Geniş kaynaklı eşleşme görülmedi.',idle:'Otomatik kilit 10 dakika.',folders:'Engelleme modu etkin.',time:'Ek atama görülmedi.',quick:'Son hızlı tarama 2 gün önce.'})[id]};
  return {id,level,detail:demoCases[level]?.[id]||'Örnek cihazda bu ölçüt karşılanıyor.'};
 });
}
function parseSummary(text){
 const data=JSON.parse(text);
 if(!data||data.format!=='btester/1'||!Array.isArray(data.rows)||data.rows.length!==ids.length)throw Error();
 const seen=new Set();
 return data.rows.map(row=>{
  if(!row||!ids.includes(row.id)||!levels.includes(row.level)||seen.has(row.id))throw Error();
  seen.add(row.id);
  return {id:row.id,level:row.level,detail:'Özet dosyası ayrıntı içermez. Yerel HTML raporuna bakın.'};
 });
}
const root=$('demo');
root.innerHTML=`
 <div class="dashheading"><div><span class="kicker">${local?'BTESTER   /   1.0 RC1':'CANLI DEMO'}</span>
 <h2 id="headline"></h2></div><div class="controls">
 ${local?'':'<button id="newDemo">Örneği çalıştır</button><button id="import">Özet aç</button>'}
 <button id="print">PDF / Yazdır</button></div></div>
 <p class="sub" id="notice" aria-live="polite"></p>
 <div id="run" hidden><div id="runtext" aria-live="polite"></div><progress max="8" value="0"></progress></div>
 <div id="result">
 <div class="dashboard">
 <div class="stats"><div class="dial"><div id="ring"><div><b id="ct"></b><small>kontrol</small></div></div></div>
 <div id="numbers" aria-label="Duruma göre süz"></div></div>
 <div class="toolrow"><input id="q" type="search" placeholder="Kontrol ara" aria-label="Kontrol ara">
 <select id="category" aria-label="Kategori"><option value="">Tüm kategoriler</option></select>
 <button id="changed" hidden>Yalnız değişenler</button><button id="reset">Sıfırla</button>
 <span id="found" role="status"></span></div>
 <div class="titles"><div>Durum</div><div>Kontrol</div><div>Gözlem</div></div><div id="entries"></div>
 <button id="more">Tüm sonuçları göster</button>
 </div>
 <div class="options"><div><b>İki denetimi karşılaştır</b><p id="diff">Aynı cihazın önceki özetini açarak durum değişikliklerini görebilirsin.</p></div>
 <div class="controls"><button id="compare">Önceki özeti seç</button><button id="exampleDiff" ${local?'hidden':''}>Örnek değişimi gör</button><button id="single" hidden>Karşılaştırmayı kapat</button></div></div>
 <p class="footnote">Bir satırı açarak öneriyi oku. Belirsiz kontroller için yeterli veri yoktur. Geniş grup eşleşmesi yalnız doğrudan atamalara ve yaygın grup adlarına bakar. Güvenlik duvarında açıkça belirtilen TCP ve UDP portları ile genel adres kalıpları incelenir. Kurallar erişim kanıtı değildir. Geçmiş olaylar tek başına ihlal göstermez.</p>
 </div>
 <input type="file" id="pick" accept=".json,application/json" hidden>
 <p role="alert" id="error" hidden></p>`;
for(const g of groups)$('category').append(new Option(g,g));
let data=local?window.auditRows:sample(), origin=local?'local':'demo', previous=null,filter='',diffOnly=false,all=local,mode='read',timer;
function count(k){return data.filter(r=>r.level===k).length}
function diff(r){return previous&&previous.get(r.id)!==r.level}
function el(tag,t,css){const n=document.createElement(tag);if(t!==undefined)n.textContent=t;if(css)n.className=css;return n;}
function reset(){filter='';$('category').value='';$('q').value='';diffOnly=false;all=local;}
function paint(){
 const example=origin==='demo';
 $('headline').textContent=example?'Örnek denetim raporu':local?'Windows denetim raporu':'Yerel özet';
 $('notice').textContent=example?'Kurgusal Windows 11 verileri gösteriliyor. Bu tarayıcı cihazını taramaz.':local?'Bu bilgisayarda oluşturuldu. Ayrıntılı raporu kurum içinde tut.':'Seçtiğin özet yalnızca bu sekmede açıldı. Kimlik ve gözlem ayrıntısı içermez.';
 $('exampleDiff').hidden=!example||!!previous;$('compare').hidden=example||!!previous;$('single').hidden=!previous;
 $('diff').textContent=previous?data.filter(diff).length+' kontrolün durumu değişti. Önceki durum satırda yer alır.':example?'Örnek ayarların düzenlenmesinin raporu nasıl değiştirdiğini gör.':'Aynı cihazın daha önce ürettiği Ozet.json dosyasını seç. Dosyalar cihaz kimliği içermez.';
 $('changed').hidden=!previous;$('changed').setAttribute('aria-pressed',String(diffOnly));
 let offset=0;
 $('ring').style.background='conic-gradient('+levels.map((k,i)=>{let s=offset;offset+=100*count(k)/data.length;return colors[i]+' '+s+'% '+offset+'%'}).join(',')+')';
 $('numbers').dataset.total=data.length+'\nkontrol';$('ct').textContent=data.length;$('numbers').replaceChildren();
 levels.forEach((k,i)=>{
  const b=el('button',undefined,'stat '+k);b.append(el('b',count(k)),el('span',words[i]));
  b.setAttribute('aria-pressed',String(filter===k));
  b.onclick=()=>{filter=filter===k?'':k;all=true;paint();$('numbers').children[i].focus({preventScroll:true})};$('numbers').append(b);
 });
 list();
}
function list(){
 const q=normalize($('q').value.trim()),section=$('category').value;
 let shown=0,visible=0;
 $('entries').replaceChildren();
 const sorted=data.slice().sort((a,b)=>levels.indexOf(a.level)-levels.indexOf(b.level));
 for(const r of sorted){
  const [group,title,help]=cat[r.id];
  const match=(!filter||filter===r.level)&&(!section||section===group)&&(!q||normalize([group,title,help,r.detail,r.id].join(' ')).includes(q))&&(!diffOnly||diff(r));
  const n=el('details');n.hidden=!match||(!all&&shown>=6);if(match)shown++;if(!n.hidden)visible++;
  const summary=el('summary'),status=el('span',names[r.level],'pill '+r.level),head=el('div'),observed=el('div',r.detail,'detail');
  head.append(el('b',title),el('small',group));
  if(diff(r))observed.append(el('small','Önceki durum · '+names[previous.get(r.id)],'prev'));
  summary.append(status,head,observed);const note=el('div',undefined,'advice');note.append(el('b','Öneri  '),document.createTextNode(help));n.append(summary,note);
  $('entries').append(n);
 }
 if(!shown)$('entries').append(el('p','Eşleşme yok. Filtreleri sıfırlayabilirsin.','empty'));
 $('found').textContent=visible+' / '+shown+' kayıt';$('more').hidden=shown<=6;$('more').textContent=all?'Daha az göster':'Tüm sonuçları göster ('+shown+')';
}
$('q').oninput=()=>{all=true;list()};$('category').onchange=()=>{all=true;list()};
$('reset').onclick=()=>{reset();paint()};$('more').onclick=()=>{all=!all;list();if(!all)$('demo').scrollIntoView()};
$('changed').onclick=()=>{diffOnly=!diffOnly;all=true;paint()};
$('single').onclick=()=>{previous=null;if(origin==='demo')data=sample();reset();paint()};
$('exampleDiff').onclick=()=>{previous=new Map(data.map(x=>[x.id,x.level]));data=sample(true);reset();diffOnly=all=true;paint()};
function choose(action){mode=action;$('pick').value='';$('pick').click()}
$('compare').onclick=()=>choose('compare');
$('pick').onchange=async()=>{
 const file=$('pick').files[0];if(!file)return;
 try {
  if(file.size>262144)throw Error();
  const rows=parseSummary(await file.text());
  if(mode==='read'){origin='import';data=rows;previous=null;}else{previous=new Map(rows.map(x=>[x.id,x.level]));}
  reset();all=true;$('error').hidden=true;paint();
 }catch{$('error').textContent='Dosya okunamadı. Bu sürümün oluşturduğu Ozet.json dosyasını seç.';$('error').hidden=false;$('error').scrollIntoView({block:'center'})}
};
function run(){
 clearInterval(timer);root.scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth'});
 $('run').hidden=false;$('result').hidden=true;$('error').hidden=true;
 $('headline').textContent='Örnek denetim çalışıyor';$('notice').textContent='Bu simülasyonda yalnızca kurgusal veriler kullanılır.';
 $('import').disabled=$('print').disabled=true;let i=0;
 function advance(){
   if(i>=groups.length){clearInterval(timer);$('run').hidden=true;$('result').hidden=false;$('import').disabled=$('print').disabled=false;origin='demo';data=sample();previous=null;reset();paint();return}
   $('runtext').textContent=(i+1)+' / 8 · '+groups[i];$('run').querySelector('progress').value=++i;
 }
 advance();timer=setInterval(advance,235);
}
paint();
if(!local){
 $('play').onclick=$('newDemo').onclick=run;
 $('get').onclick=()=>$('download').showModal();
 $('download').querySelector('.close').onclick=()=>$('download').close();
 $('import').onclick=()=>choose('read');
 if(location.hash==='#indir')$('download').showModal();
 if(location.hash==='#baslat')run();
}
let state;
addEventListener('beforeprint',()=>{state=Array.from($('entries').querySelectorAll('details'),d=>{let s=[d,d.hidden,d.open];d.hidden=false;d.open=true;return s})});
addEventListener('afterprint',()=>state?.forEach(([d,h,o])=>{d.hidden=h;d.open=o}));
$('print').onclick=()=>window.print();
})();
