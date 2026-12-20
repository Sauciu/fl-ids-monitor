/* bieudo.js - hai biểu đồ so sánh có / không phòng thủ và các nút chọn */
(function(){
"use strict";
var D=window.FLIDS_DATA||{results:{},meta:{}};
var G=["DDoS","DoS","Mirai","Recon","Web-based","BruteForce","Spoofing"];
var N=(D.meta&&D.meta.counts)||{};
var S={mal:30,fpr:"0.01"};
function R(a,m,g){var r=D.results[a+"|"+m];return r&&r[S.fpr]&&r[S.fpr][g]?r[S.fpr][g]:null}
function pc(x){return (100*x).toFixed(1)}
function $(i){return document.getElementById(i)}
function seg(id,opts,cur,fn){
  var el=$(id);el.innerHTML=opts.map(function(o){return '<button type="button" data-v="'+o[0]+'" aria-pressed="'+(String(o[0])===String(cur))+'">'+o[1]+'</button>'}).join("");
  el.onclick=function(e){var b=e.target.closest("button");if(b){fn(b.getAttribute("data-v"));draw()}};
}
function chart(agg,color){
  var W=520,rh=46,top=6,lx=92,x0=100,x1=458,H=top+G.length*rh+26;
  function X(v){return x0+(x1-x0)*v}
  var s='<svg viewBox="0 0 '+W+' '+H+'" role="img" aria-label="Recall theo nhóm">';
  [0,.5,1].forEach(function(t){s+='<line class="gl" x1="'+X(t)+'" x2="'+X(t)+'" y1="'+top+'" y2="'+(H-22)+'"/><text class="ax" x="'+X(t)+'" y="'+(H-6)+'" text-anchor="middle">'+(t*100)+'%</text>'});
  G.forEach(function(g,i){
    var a=R(agg,S.mal,g),b=R("FedAvg",0,g);if(!a||!b)return;
    var y=top+i*rh+rh/2,bw=Math.max(X(a[0])-x0,1),r=Math.min(5,bw/2);
    s+='<text x="'+lx+'" y="'+(y+5)+'" text-anchor="end" style="font-size:15px;font-weight:600">'+g+'</text>';
    s+='<path d="M'+x0+','+(y-10)+' H'+(x0+bw-r)+' Q'+(x0+bw)+','+(y-10)+' '+(x0+bw)+','+(y-10+r)+' V'+(y+10-r)+' Q'+(x0+bw)+','+(y+10)+' '+(x0+bw-r)+','+(y+10)+' H'+x0+' Z" fill="'+color+'"><title>'+g+': '+pc(a[0])+'% (không bị tấn công: '+pc(b[0])+'%)</title></path>';
    s+='<rect x="'+(X(b[0])-1.5)+'" y="'+(y-15)+'" width="3" height="30" rx="1.5" fill="var(--base)"/>';
    var lxp=Math.max(X(a[0]),X(b[0]))+9;
    s+='<text x="'+lxp+'" y="'+(y+5)+'" style="font-size:15px;font-weight:650">'+pc(a[0])+'%</text>';
  });
  return s+'</svg>';
}
function card(id,title,who,agg,color){
  $(id).innerHTML='<h2><i style="background:'+color+'"></i>'+title+'</h2><p class="who">'+who+'</p>'+
  '<div class="key"><span><s style="background:'+color+'"></s>Recall khi bị tấn công</span><span><b></b>Khi không bị tấn công</span></div>'+chart(agg,color);
}
function draw(){
  var m=S.mal;
  seg("mal",[[10,"10%"],[20,"20%"],[30,"30%"]],m,function(v){S.mal=+v});
  seg("fpr",[["0.01","1%"],["0.05","5%"]],S.fpr,function(v){S.fpr=v});
  card("left","Không có phòng thủ","Gộp bằng FedAvg, "+m+"% client độc hại","FedAvg","var(--fa)");
  card("right","Có phòng thủ","Gộp bằng Trimmed Mean, "+m+"% client độc hại","TrimmedMean","var(--tm)");
  var rows=G.map(function(g){var f=R("FedAvg",m,g),t=R("TrimmedMean",m,g),c=R("FedAvg",0,g);return f&&t&&c?{g:g,c:c[0],f:f[0],t:t[0],d:t[0]-f[0],n:N[g]||0}:null}).filter(Boolean);
  if(!rows.length){$("sum").innerHTML="Chưa có số liệu.";$("tbl").innerHTML="";return}
  var best=rows.slice().sort(function(a,b){return b.d-a.d})[0];
  var low=rows.filter(function(r){return r.t<0.5}).map(function(r){return r.g});
  var worst=rows.slice().sort(function(a,b){return (b.c-b.f)-(a.c-a.f)})[0];
  $("sum").innerHTML='<p>Khi không phòng thủ, <b>'+worst.g+'</b> giảm nhiều nhất: từ '+pc(worst.c)+'% xuống '+pc(worst.f)+'%.</p>'+
   '<p>Trimmed Mean giúp nhiều nhất ở <b>'+best.g+'</b>: <span class="pos">+'+(100*best.d).toFixed(1)+' điểm %</span>.</p>'+
   (low.length?'<p>Vẫn còn thấp (dưới 50%) sau phòng thủ: <b>'+low.join(", ")+'</b>. Phòng thủ giảm thiệt hại nhưng không giải quyết hết.</p>':'');
  $("tbl").innerHTML='<table><thead><tr><th>Nhóm</th><th>Không bị tấn công</th><th>Không phòng thủ</th><th>Có phòng thủ</th><th>Chênh lệch</th><th>Bỏ sót (có phòng thủ)</th></tr></thead><tbody>'+
   rows.map(function(r){return '<tr><td>'+r.g+'</td><td>'+pc(r.c)+'%</td><td>'+pc(r.f)+'%</td><td>'+pc(r.t)+'%</td><td>'+(r.d>=0?'+':'')+(100*r.d).toFixed(1)+'</td><td>'+Math.round((1-r.t)*r.n).toLocaleString("en-US")+' / '+r.n.toLocaleString("en-US")+'</td></tr>'}).join("")+'</tbody></table>';
  if(window.APP&&window.APP.drawScan)window.APP.drawScan();
}
window.APP={D:D,G:G,S:S,$:$,draw:draw};
draw();
})();