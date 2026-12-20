/* quet.js - quét file CSV hoặc PCAP theo từng đợt: làm sạch, ghép cột, chạy hai mô hình, tổng hợp kết quả */
(function(){
"use strict";
var A=window.APP,D=A.D,G=A.G,S=A.S,$=A.$,Cz=window.FLIDS,vc={};
var BATCH=5000,DEDUP_CAP=3000000,FLAG_CAP=200000,SHOW=100;
var CFG=null,AG=null,RUN=0,timer=null,PEND=null;

function esc(t){return String(t).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
function nf(x){return x.toLocaleString("en-US")}
function msg(t,bad){var e=$("scanMsg");e.textContent=t;e.className="msg"+(bad?" bad":"")}
function model(agg){var k=agg+"|"+S.mal+"|"+((D.meta.seeds||[42])[0]),x=D.models&&D.models[k];if(!x||!x.thr||x.thr[S.fpr]==null)return null;if(!vc[k])vc[k]=Cz.b64ToF32(x.w);return{vec:vc[k],thr:x.thr[S.fpr]}}
function hash(str){var h1=0xdeadbeef,h2=0x41c6ce57,i,c;for(i=0;i<str.length;i++){c=str.charCodeAt(i);h1=Math.imul(h1^c,2654435761);h2=Math.imul(h2^c,1597334677)}h1=Math.imul(h1^(h1>>>16),2246822507)^Math.imul(h2^(h2>>>13),3266489909);h2=Math.imul(h2^(h2>>>16),2246822507)^Math.imul(h1^(h1>>>13),3266489909);return 4294967296*(2097151&h2)+(h1>>>0)}
function splitLine(p,d){
  if(p.indexOf('"')<0)return p.split(d);
  var out=[],cur="",q=false,i,c;
  for(i=0;i<p.length;i++){c=p[i];
    if(q){if(c==='"'){if(p[i+1]==='"'){cur+='"';i++}else q=false}else cur+=c}
    else if(c==='"')q=true;
    else if(c===d){out.push(cur);cur=""}
    else cur+=c}
  out.push(cur);return out;
}

/* ---------- thanh tiến trình ---------- */
function setProg(f,n){
  var e=$("prog");
  if(f==null){e.innerHTML="";return}
  var pc=Math.min(100,Math.round(100*f));
  if(!$("pbarFill")){
    e.innerHTML='<div class="prog"><div class="pbar"><i id="pbarFill"></i></div><span id="pbarTxt"></span><button class="btn" id="bStop" type="button">Dừng</button></div>';
    $("bStop").onclick=function(){RUN++;setProg(null);msg("Đã dừng quét.")};
  }
  $("pbarFill").style.width=pc+"%";
  $("pbarTxt").textContent="Đang quét "+pc+"% ("+nf(n||0)+" dòng đã xử lý)";
}

/* ---------- đọc CSV theo luồng ---------- */
async function* csvRows(blob,delim,st){
  var rd=blob.stream().getReader(),dec=new TextDecoder("utf-8"),rest="",lineNo=0,out=[],ln=[],hs=[],r,txt,parts,q,p,row;
  for(;;){
    r=await rd.read();
    if(r.done)txt=dec.decode();else{st.bytes+=r.value.length;txt=dec.decode(r.value,{stream:true})}
    parts=(rest+txt).split("\n");rest=r.done?"":parts.pop();
    for(q=0;q<parts.length;q++){
      p=parts[q];lineNo++;if(lineNo===1)continue;
      if(p.charCodeAt(p.length-1)===13)p=p.slice(0,-1);
      if(!p.length)continue;
      row=splitLine(p,delim);if(row.length<2)continue;
      out.push(row);ln.push(lineNo);hs.push(hash(p));
      if(out.length>=BATCH){yield{rows:out,ln:ln,hs:hs};out=[];ln=[];hs=[]}
    }
    if(r.done)break;
  }
  if(out.length)yield{rows:out,ln:ln,hs:hs};
}

/* ---------- mở file ---------- */
function ident(){var a=[],i;for(i=0;i<39;i++)a.push(i);return a}
async function openBlob(blob,name,isSample){
  $("proj").hidden=!isSample;
  RUN++;CFG=null;AG=null;PEND=null;$("mapBox").innerHTML="";$("scanOut").innerHTML="";setProg(null);$("winBox").hidden=true;
  try{
    if(!Cz||!D.scaler){msg("Công cụ chưa được cài đặt đầy đủ (thiếu file mô hình data.js). Hãy liên hệ người quản trị trang.",1);return}
    var m4=new Uint8Array(await blob.slice(0,4).arrayBuffer());
    if(m4.length>=4&&window.PCAP&&PCAP.isMagic(m4)){
      CFG={kind:"pcap",blob:blob,name:name,featIdx:ident(),labelIdx:-1,filled:[],delim:","};
      $("winBox").hidden=false;msg("Đang chuyển gói tin thành đặc trưng...");startScan();return;
    }
    var head=await blob.slice(0,262144).text();
    if(head.charCodeAt(0)===0xFEFF)head=head.slice(1);
    var nl=head.indexOf("\n"),first=(nl<0?head:head.slice(0,nl)).replace(/\r$/,"");
    if(!first.length){msg("File trống.",1);return}
    var d=",",cnt={",":first.split(",").length,";":first.split(";").length,"\t":first.split("\t").length};
    if(cnt[";"]>cnt[d])d=";";if(cnt["\t"]>cnt[d])d="\t";
    var header=splitLine(first,d).map(function(s){return s.trim()});
    var mc=Cz.mapColumns(header);
    if(mc.missing.length>15){msg("File này không giống dữ liệu CIC-IoT2023: thiếu "+mc.missing.length+" / 39 cột đặc trưng (ví dụ: "+mc.missing.slice(0,4).join(", ")+"). File CSV cần có các cột đặc trưng của CIC-IoT2023 (ví dụ Header_Length, Protocol Type, Rate, Tot size). Bạn cũng có thể chọn file PCAP.",1);return}
    var base={kind:"csv",blob:blob,name:name,delim:d,header:header};
    if(mc.missing.length){PEND={base:base,mc:mc};showMap();return}
    CFG=Object.assign(base,{featIdx:mc.featIdx,labelIdx:mc.labelIdx,filled:[]});startScan();
  }catch(e){msg("Không đọc được file: "+e.message,1)}
}
function showMap(){
  var P=PEND.base,mc=PEND.mc,h='<div class="card" style="margin-top:18px"><h2 style="font-size:18px">Ghép cột còn thiếu</h2><p class="who">File thiếu '+mc.missing.length+' / 39 cột đặc trưng. Nếu file của bạn có cột tương đương dưới tên khác, hãy chọn nó. Cột nào không ghép được sẽ điền 0 và độ tin cậy giảm.</p><div class="map">';
  mc.featIdx.forEach(function(ix,j){if(ix>=0)return;
    h+='<label>'+esc(Cz.FEATURES[j])+'<select data-j="'+j+'"><option value="-1">(không có, điền 0)</option>'+P.header.map(function(c,k){return '<option value="'+k+'">'+esc(c)+'</option>'}).join("")+'</select></label>'});
  h+='</div><button class="btn main" id="bMap" type="button">Quét với cách ghép này</button></div>';
  $("mapBox").innerHTML=h;msg("Có "+mc.missing.length+" cột chưa khớp tên. Hãy ghép cột bên dưới rồi bấm quét.");
  $("bMap").onclick=function(){
    var fi=PEND.mc.featIdx.slice(),filled=[];
    Array.prototype.forEach.call($("mapBox").querySelectorAll("select"),function(sel){var j=+sel.getAttribute("data-j"),v=+sel.value;fi[j]=v;if(v<0)filled.push(Cz.FEATURES[j])});
    $("mapBox").innerHTML="";
    CFG=Object.assign(PEND.base,{featIdx:fi,labelIdx:PEND.mc.labelIdx,filled:filled});startScan();
  };
}

/* ---------- quét ---------- */
function newAG(){return{read:0,n:0,dup:0,bad:0,inf:0,sumZ:0,cells:0,seen:CFG.kind==="csv"?new Set():null,dedupCapped:false,labeled:null,
  na:0,nb:0,pg:{},A:{da:0,fb:0,pg:{}},B:{da:0,fb:0,pg:{}},fa:0,fb:0,onlyN:0,onlyFA:0,only:[],show:[],flagN:0,flagLines:[],noModel:false,done:false,st:{bytes:0,packets:0,skipped:0}}}
async function startScan(){
  var my=++RUN;AG=newAG();
  var ma=model("FedAvg"),mb=model("TrimmedMean");
  if(!ma||!mb){AG.noModel=true;AG.done=true;render();return}
  setProg(0,0);
  var src=CFG.kind==="pcap"?PCAP.rows(CFG.blob,+$("win").value||10,AG.st):csvRows(CFG.blob,CFG.delim,AG.st);
  try{
    for await(var b of src){
      if(my!==RUN)return;
      batch(b,ma,mb);
      setProg(AG.st.bytes/Math.max(1,CFG.blob.size),AG.read);
      await new Promise(function(r){setTimeout(r,0)});
    }
  }catch(e){if(my===RUN){setProg(null);msg("Lỗi khi đọc file: "+e.message,1)}return}
  if(my!==RUN)return;
  setProg(null);AG.done=true;
  if(!AG.n){msg("File không có dòng dữ liệu hợp lệ.",1);$("scanOut").innerHTML="";return}
  if(AG.labeled&&!(AG.na+AG.nb))AG.labeled=false;
  msg("Đã quét "+nf(AG.n)+" "+(CFG.kind==="pcap"?"cửa sổ gói tin":"dòng")+" từ "+CFG.name+(AG.labeled?"":". File không có cột nhãn nên chỉ đếm số cảnh báo."));
  render();
}
function batch(b,ma,mb){
  var rows=b.rows,keep=[],i,j,a,c,v,r,ix,fi=CFG.featIdx,semi=CFG.delim===";";
  for(i=0;i<rows.length;i++){
    AG.read++;
    if(b.hs&&AG.seen){
      if(AG.seen.has(b.hs[i])){AG.dup++;continue}
      if(AG.seen.size<DEDUP_CAP)AG.seen.add(b.hs[i]);else AG.dedupCapped=true;
    }
    keep.push(i);
  }
  var n=keep.length;if(!n)return;
  var X=new Float64Array(n*39);
  for(a=0;a<n;a++){r=rows[keep[a]];
    for(j=0;j<39;j++){ix=fi[j];if(ix<0)continue;c=r[ix];
      v=typeof c==="number"?c:(c==null?NaN:parseFloat(semi?String(c).replace(",","."):c));
      if(isFinite(v))X[a*39+j]=v;
      else if(typeof c==="string"&&(v===Infinity||v===-Infinity||/inf/i.test(c)))AG.inf++;
      else AG.bad++}}
  var Z=Cz.standardize(X,D.scaler.mean,D.scaler.std);
  for(a=0;a<n;a++)for(j=0;j<39;j++)if(fi[j]>=0){AG.sumZ+=Math.min(Math.abs(Z[a*39+j]),1000);AG.cells++}
  var ys=null,gs=null;
  if(CFG.labelIdx>=0){
    ys=new Array(n);gs=new Array(n);var known=0;
    for(a=0;a<n;a++){var li=Cz.labelInfo(rows[keep[a]][CFG.labelIdx]||"");ys[a]=li.y;gs[a]=li.g;if(li.y!=null)known++}
    if(AG.labeled===null)AG.labeled=known>0;
  }else if(AG.labeled===null)AG.labeled=false;
  var sa=Cz.scoresOf(ma.vec,Z),sb=Cz.scoresOf(mb.vec,Z);
  for(a=0;a<n;a++){
    var wa=sa[a]>ma.thr,wb=sb[a]>mb.thr,y=ys?ys[a]:null,g=gs?gs[a]:null,ln=b.ln[keep[a]],mt=b.meta?b.meta[keep[a]]:null;
    AG.n++;if(wa)AG.fa++;if(wb)AG.fb++;
    if(AG.labeled){
      if(y===0){AG.nb++;if(wa)AG.A.fb++;if(wb)AG.B.fb++}
      else if(y===1){AG.na++;if(wa)AG.A.da++;if(wb)AG.B.da++;
        if(g&&G.indexOf(g)>=0){AG.pg[g]=(AG.pg[g]||0)+1;if(wa)AG.A.pg[g]=(AG.A.pg[g]||0)+1;if(wb)AG.B.pg[g]=(AG.B.pg[g]||0)+1}}
    }
    if(wb&&!wa&&(!AG.labeled||y===1)){AG.onlyN++;if(AG.only.length<SHOW)AG.only.push({ln:ln,g:AG.labeled?(g||"Attack"):"-"})}
    if(wa&&!wb&&AG.labeled&&y===1)AG.onlyFA++;
    if(wa||wb){AG.flagN++;
      if(mt&&AG.show.length<SHOW)AG.show.push({ln:ln,m:mt,wa:wa,wb:wb,sa:sa[a],sb:sb[a]});
      if(AG.flagLines.length<FLAG_CAP)AG.flagLines.push([ln,AG.labeled?(g||(y===1?"Attack":"")):"",wa?"canh_bao":"khong",wb?"canh_bao":"khong",sa[a].toFixed(3),sb[a].toFixed(3)].concat(mt?[mt.a,mt.b,mt.p1,mt.p2,mt.proto,mt.hint]:[]).join(","))}
  }
}

/* ---------- hiển thị ---------- */
function cleanCard(){
  var c=AG,pc=CFG.kind==="pcap",h='<div class="card clean"><h2>Kết quả làm sạch dữ liệu</h2><div class="chips">';
  if(pc)h+='<span class="chip"><b>'+nf(c.st.packets)+'</b> gói tin đọc được</span><span class="chip'+(c.st.skipped?' warn':'')+'"><b>'+nf(c.st.skipped)+'</b> gói bỏ qua (không đọc được)</span>';
  h+='<span class="chip"><b>'+nf(c.read)+'</b> '+(pc?'cửa sổ gói tin':'dòng đọc được')+'</span>';
  if(!pc)h+='<span class="chip'+(c.dup?' warn':'')+'"><b>'+nf(c.dup)+'</b> dòng trùng đã bỏ</span>'+
   '<span class="chip'+(c.bad?' warn':'')+'"><b>'+nf(c.bad)+'</b> ô trống hoặc không phải số, đã điền 0</span>'+
   '<span class="chip'+(c.inf?' warn':'')+'"><b>'+nf(c.inf)+'</b> ô vô cực, đã điền 0</span>'+
   '<span class="chip'+(CFG.filled.length?' warn':'')+'"><b>'+CFG.filled.length+'</b> cột thiếu, điền 0</span>';
  h+='<span class="chip"><b>'+nf(c.n)+'</b> đưa vào mô hình</span></div>';
  if(pc)h+='<p class="warnline">Đặc trưng được tính từ gói tin theo cách xấp xỉ bộ dữ liệu CIC-IoT2023 (cửa sổ '+(+$("win").value||10)+' gói, gom theo cặp máy). Bộ dữ liệu gốc không công bố công thức chi tiết nên kết quả chỉ mang tính tham khảo.</p>';
  if(CFG.filled.length)h+='<p class="warnline">Cột điền 0: '+esc(CFG.filled.join(", "))+'. Kết quả kém tin cậy hơn vì mô hình không thấy các đặc trưng này.</p>';
  var mz=c.cells?c.sumZ/c.cells:0;
  if(mz>10)h+='<p class="warnline">Giá trị trong file lệch rất xa dữ liệu mô hình đã học (độ lệch trung bình '+mz.toFixed(0)+'). Có thể file không cùng loại hoặc khác đơn vị đo, kết quả có thể không đáng tin.</p>';
  if(c.dedupCapped)h+='<p class="warnline">File rất lớn: chỉ kiểm tra trùng lặp trong '+nf(DEDUP_CAP)+' dòng đầu.</p>';
  return h+'</div>';
}
function scanCard(m,agg,title,color){
  var h='<section class="card"><h2><i style="background:'+color+'"></i>'+title+'</h2><p class="who">'+(agg=="FedAvg"?"FedAvg":"Trimmed Mean")+", "+S.mal+"% client độc hại</p>",n=AG.n;
  if(!AG.labeled){
    var nw=agg=="FedAvg"?AG.fa:AG.fb;
    return h+'<div class="big"><div><b>'+nf(nw)+'</b><span>cảnh báo tấn công</span></div><div><b>'+(100*nw/n).toFixed(1)+'%</b><span>trên '+nf(n)+' '+(CFG.kind==="pcap"?"cửa sổ":"dòng")+'</span></div></div></section>';
  }
  h+='<div class="big"><div><b>'+(AG.na?(100*m.da/AG.na).toFixed(1)+'%':'-')+'</b><span>tấn công bị phát hiện ('+nf(m.da)+' / '+nf(AG.na)+')</span></div><div><b>'+(AG.nb?(100*m.fb/AG.nb).toFixed(1)+'%':'-')+'</b><span>báo nhầm ('+nf(m.fb)+' / '+nf(AG.nb)+')</span></div></div>';
  G.forEach(function(g){var t=AG.pg[g];if(!t)return;var q=(m.pg[g]||0)/t;h+='<div class="gb"><span>'+g+'</span><i><u style="width:'+(100*q)+'%;background:'+color+'"></u></i><em>'+(100*q).toFixed(1)+'%</em></div>'});
  return h+'</section>';
}
function render(){
  var o=$("scanOut");
  if(!AG){o.innerHTML="";return}
  if(AG.noModel){o.innerHTML='<div class="card"><p class="who">Chưa có mô hình cho lựa chọn này trong data.js.</p></div>';return}
  var h=cleanCard(),n=AG.n,unit=CFG.kind==="pcap"?"cửa sổ":"dòng",t;
  if(AG.labeled){
    var net=AG.onlyN-AG.onlyFA;
    if(!AG.onlyN&&!AG.onlyFA)t='Hai mô hình phát hiện số tấn công như nhau trên file này.';
    else t='Có phòng thủ phát hiện <b>'+(net>=0?'thêm '+nf(net):'ít hơn '+nf(-net))+'</b> tấn công so với không phòng thủ (trên '+nf(AG.na)+' tấn công). Cụ thể: '+nf(AG.onlyN)+' tấn công chỉ bên có phòng thủ bắt được, '+nf(AG.onlyFA)+' tấn công chỉ bên không phòng thủ bắt được.';
  }else t='Không phòng thủ cảnh báo <b>'+nf(AG.fa)+'</b> '+unit+', có phòng thủ cảnh báo <b>'+nf(AG.fb)+'</b> '+unit+' (trên '+nf(n)+' '+unit+').';
  if(!AG.labeled&&n<30)t+='</p><p>Mức rủi ro của file: <b>chưa kết luận được</b>, vì chỉ có '+nf(n)+' '+unit+' (cần ít nhất 30 để so tỉ lệ có ý nghĩa).';
  else if(!AG.labeled){
    var pr=AG.fb/n,lv=pr<0.05?"Thấp":(pr<0.3?"Trung bình":"Cao");
    t+='</p><p>Mức rủi ro của file: <b>'+lv+'</b> ('+(100*pr).toFixed(1)+'% '+unit+' bị mô hình có phòng thủ cảnh báo; quy ước của công cụ: dưới 5% thấp, dưới 30% trung bình, từ 30% cao).';
  }
  h+='<div class="card sum" style="margin-bottom:18px"><p style="font-size:18px">'+t+'</p></div>';
  h+='<div class="two">'+scanCard(AG.A,"FedAvg","Không có phòng thủ","var(--fa)")+scanCard(AG.B,"TrimmedMean","Có phòng thủ","var(--tm)")+'</div>';
  if(CFG.kind==="pcap"){
    var ex=AG.show.length?AG.show[0].m:{p1:1,p2:10};
    h+='<div class="card" style="margin-top:18px"><div class="bar" style="justify-content:space-between"><h2 style="font-size:18px;margin:0">Các cửa sổ gói tin bị cảnh báo ('+nf(AG.flagN)+')</h2><button class="btn" id="bDl" type="button">Tải danh sách cảnh báo (CSV)</button></div>';
    if(AG.show.length){
      h+='<div class="scroll"><table><thead><tr><th>Cửa sổ</th><th>Cặp máy (IP)</th><th>Gói tin số</th><th>Giao thức</th><th>Dấu hiệu (luật đơn giản)</th><th>Không phòng thủ</th><th>Có phòng thủ</th></tr></thead><tbody>'+
       AG.show.map(function(k){var m=k.m;return '<tr><td>'+k.ln+'</td><td class="l">'+esc(m.a)+' &harr; '+esc(m.b)+'</td><td>'+m.p1+' đến '+m.p2+'</td><td>'+esc(m.proto)+'</td><td class="l">'+esc(m.hint)+'</td><td>'+(k.wa?'<span class="tag yes">Cảnh báo</span>':'-')+'</td><td>'+(k.wb?'<span class="tag yes">Cảnh báo</span>':'-')+'</td></tr>'}).join("")+'</tbody></table></div>'+
       (AG.flagN>SHOW?'<p class="msg">Chỉ hiện '+SHOW+' cửa sổ đầu. Tải CSV để xem đầy đủ.</p>':'');
    }else h+='<p class="msg">Không có cửa sổ nào bị cảnh báo.</p>';
    h+='<div class="msg"><p style="margin:0 0 6px">Mô hình chỉ cho biết một cửa sổ là <b>đáng ngờ</b> hay <b>bình thường</b>, không cho biết đó là loại tấn công nào.</p><p style="margin:0 0 6px">Cột "Dấu hiệu" là nhận xét nhanh của công cụ dựa trên các gói trong cửa sổ (ví dụ có nhiều gói SYN). Đây chỉ là gợi ý, không phải kết luận của mô hình AI.</p><p style="margin:0">Để xem lại các gói đó trong Wireshark: mở file PCAP, gõ dòng sau vào ô lọc ở phía trên rồi nhấn Enter: <b>frame.number &gt;= '+ex.p1+' &amp;&amp; frame.number &lt;= '+ex.p2+'</b>. Hai con số lấy từ cột "Gói tin số" của dòng bạn quan tâm (ở đây là của dòng đầu tiên trong bảng).</p></div></div>';
  }else{
  var col="Dòng trong file";
  h+='<div class="card" style="margin-top:18px"><div class="bar" style="justify-content:space-between"><h2 style="font-size:18px;margin:0">'+(AG.labeled?'Các '+unit+' tấn công chỉ có phòng thủ mới bắt được':'Các '+unit+' chỉ có phòng thủ cảnh báo')+' ('+nf(AG.onlyN)+')</h2><button class="btn" id="bDl" type="button">Tải danh sách cảnh báo (CSV)</button></div>';
  if(AG.only.length){
    h+='<div class="scroll"><table><thead><tr><th>'+col+'</th><th>Nhóm</th><th>Không phòng thủ</th><th>Có phòng thủ</th></tr></thead><tbody>'+
     AG.only.map(function(k){return '<tr><td>'+k.ln+'</td><td>'+esc(k.g)+'</td><td><span class="tag no">'+(AG.labeled?"Bỏ sót":"Không cảnh báo")+'</span></td><td><span class="tag yes">'+(AG.labeled?"Phát hiện":"Cảnh báo")+'</span></td></tr>'}).join("")+'</tbody></table></div>'+
     (AG.onlyN>SHOW?'<p class="msg">Chỉ hiện '+SHOW+' dòng đầu. Tải CSV để xem đầy đủ.</p>':'');
  }else h+='<p class="msg">Không có dòng nào khác nhau giữa hai mô hình.</p>';
  h+='<p class="msg">File CSV tải về gồm mọi dòng bị ít nhất một mô hình cảnh báo'+(AG.flagN>FLAG_CAP?' (chỉ lưu '+nf(FLAG_CAP)+' dòng đầu trong tổng '+nf(AG.flagN)+')':'')+'.</p></div>';
  }
  o.innerHTML=h;$("bDl").onclick=downloadCSV;
}
function downloadCSV(){
  var L=[(CFG.kind==="pcap"?"cua_so_so":"dong_trong_file")+",nhom_that,khong_phong_thu,co_phong_thu,diem_khong_phong_thu,diem_co_phong_thu"+(CFG.kind==="pcap"?",ip_1,ip_2,goi_dau,goi_cuoi,giao_thuc,dau_hieu":"")].concat(AG.flagLines);
  save(L.join("\n"),"canh_bao.csv");
}
function save(text,name){
  var url=URL.createObjectURL(new Blob(["\ufeff"+text],{type:"text/csv;charset=utf-8"})),el=document.createElement("a");
  el.href=url;el.download=name;document.body.appendChild(el);el.click();document.body.removeChild(el);setTimeout(function(){URL.revokeObjectURL(url)},1000);
}

/* ---------- nút bấm ---------- */
$("bSample").onclick=function(){if(D.sample)openBlob(new Blob([D.sample]),"dữ liệu mẫu",true);else msg("Chưa có dữ liệu mẫu trong công cụ. Hãy liên hệ người quản trị trang.",1)};
$("bFile").onclick=function(){$("fFile").click()};
$("fFile").onchange=function(e){var f=e.target.files[0];if(!f)return;msg("Đang mở "+f.name+"...");openBlob(f,f.name);e.target.value=""};
$("win").onchange=function(){if(CFG&&CFG.kind==="pcap")startScan()};
/* đổi tỉ lệ client độc hại hoặc FPR ở trên thì quét lại file đang mở */
A.drawScan=function(){if(!CFG)return;clearTimeout(timer);timer=setTimeout(function(){if(CFG)startScan()},200)};
})();