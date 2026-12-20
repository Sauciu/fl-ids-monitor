/* pcap.js - đọc file .pcap / .pcapng ngay trong trình duyệt và gom gói tin thành cửa sổ N gói
   theo từng cặp máy, tính 39 đặc trưng giống tên cột của CIC-IoT2023.
   Lưu ý: bộ dữ liệu gốc không công bố công thức chi tiết nên cách tính ở đây là XẤP XỈ. */
(function(){
"use strict";
var BATCH=5000;

function isMagic(b){
  var m=(b[0]<<24|b[1]<<16|b[2]<<8|b[3])>>>0;
  return m===0xa1b2c3d4||m===0xd4c3b2a1||m===0xa1b23c4d||m===0x4d3cb2a1||m===0x0a0d0d0a;
}
function ip4(d,o){return d[o]+"."+d[o+1]+"."+d[o+2]+"."+d[o+3]}
function ip6(d,o){var s="",i;for(i=0;i<16;i++)s+=(d[o+i]<16?"0":"")+d[o+i].toString(16);return s}
function mac(d,o){var s="",i;for(i=0;i<6;i++)s+=(d[o+i]<16?"0":"")+d[o+i].toString(16);return s}
function ip6s(d,o){var a=[],i;for(i=0;i<8;i++)a.push(((d[o+2*i]<<8)|d[o+2*i+1]).toString(16));return a.join(":")}
function macs(d,o){var a=[],i;for(i=0;i<6;i++)a.push((d[o+i]<16?"0":"")+d[o+i].toString(16));return a.join(":")}
function pair(a,b){return a<b?a+">"+b:b+">"+a}
function has(sp,dp,p){return sp===p||dp===p}

/* phân tích một gói tin; trả null nếu không đọc được */
function dissect(d,link,t){
  var L=d.length,o=0,et=0;
  var p={t:t,len:L,ipLen:L,hdr:0,proto:0,ttl:0,fl:0,ip:0,tcp:0,udp:0,icmp:0,igmp:0,arp:0,llc:0,
         http:0,https:0,dns:0,telnet:0,smtp:0,ssh:0,irc:0,dhcp:0,key:"",s:"",d:"",sp:0,dp:0,no:0};
  if(link===1){
    if(L<14)return null;
    et=(d[12]<<8)|d[13];o=14;
    while((et===0x8100||et===0x88a8)&&L>=o+4){et=(d[o+2]<<8)|d[o+3];o+=4}
    if(et<=1500){p.llc=1;p.hdr=3;p.key=pair(mac(d,0),mac(d,6));p.s=macs(d,6);p.d=macs(d,0);return p}
  }else if(link===113){
    if(L<16)return null;et=(d[14]<<8)|d[15];o=16;
  }else if(link===101||link===12||link===228){
    if(L<1)return null;et=(d[0]>>4)===6?0x86dd:0x0800;o=0;
  }else if(link===0||link===108){
    if(L<5)return null;et=(d[4]>>4)===6?0x86dd:0x0800;o=4;
  }else return null;

  if(et===0x0806){ /* ARP */
    if(L<o+28)return null;
    p.arp=1;p.hdr=28;p.ipLen=28;p.key=pair(ip4(d,o+14),ip4(d,o+24));p.s=ip4(d,o+14);p.d=ip4(d,o+24);return p;
  }
  var src,dst,t0,proto,frag=0;
  if(et===0x0800){
    if(L<o+20)return null;
    var ihl=(d[o]&15)*4;if(ihl<20||L<o+ihl)return null;
    p.ip=1;p.ttl=d[o+8];proto=d[o+9];p.ipLen=(d[o+2]<<8)|d[o+3];
    frag=((d[o+6]&31)<<8)|d[o+7];
    src=ip4(d,o+12);dst=ip4(d,o+16);t0=o+ihl;p.hdr=ihl;p.s=src;p.d=dst;
  }else if(et===0x86dd){
    if(L<o+40)return null;
    p.ip=1;p.ttl=d[o+7];proto=d[o+6];p.ipLen=((d[o+4]<<8)|d[o+5])+40;
    src=ip6(d,o+8);dst=ip6(d,o+24);t0=o+40;p.hdr=40;p.s=ip6s(d,o+8);p.d=ip6s(d,o+24);
  }else{ /* loại khác: gom theo cặp MAC nếu có */
    p.key=link===1?pair(mac(d,0),mac(d,6)):"khac";p.hdr=14;if(link===1){p.s=macs(d,6);p.d=macs(d,0)}return p;
  }
  p.proto=proto;p.key=pair(src,dst);
  var sp=0,dp=0;
  if(proto===6&&frag===0&&L>=t0+20){
    sp=(d[t0]<<8)|d[t0+1];dp=(d[t0+2]<<8)|d[t0+3];
    p.hdr+=(d[t0+12]>>4)*4;p.fl=d[t0+13];p.tcp=1;
  }else if(proto===17&&frag===0&&L>=t0+8){
    sp=(d[t0]<<8)|d[t0+1];dp=(d[t0+2]<<8)|d[t0+3];p.hdr+=8;p.udp=1;
  }else if(proto===1||proto===58){p.hdr+=8;p.icmp=1}
  else if(proto===2){p.hdr+=8;p.igmp=1}
  p.sp=sp;p.dp=dp;
  if(p.tcp||p.udp){
    p.http=(has(sp,dp,80)||has(sp,dp,8080))?1:0;p.https=has(sp,dp,443)?1:0;
    p.dns=has(sp,dp,53)?1:0;p.telnet=has(sp,dp,23)?1:0;p.smtp=has(sp,dp,25)?1:0;
    p.ssh=has(sp,dp,22)?1:0;p.irc=has(sp,dp,6667)?1:0;
    p.dhcp=(p.udp&&(has(sp,dp,67)||has(sp,dp,68)))?1:0;
  }
  return p;
}

/* 39 đặc trưng cho một cửa sổ gói tin, đúng thứ tự cột của CIC-IoT2023 */
function windowRow(w){
  var n=w.length,i,k,s={hdr:0,proto:0,ttl:0,fin:0,syn:0,rst:0,psh:0,ack:0,ece:0,cwr:0,http:0,https:0,dns:0,telnet:0,smtp:0,ssh:0,irc:0,
    tcp:0,udp:0,dhcp:0,arp:0,icmp:0,igmp:0,ip:0,llc:0,ipLen:0,len:0},mn=Infinity,mx=-Infinity,p;
  for(i=0;i<n;i++){
    p=w[i];
    s.hdr+=p.hdr;s.proto+=p.proto;s.ttl+=p.ttl;
    s.fin+=(p.fl&1)?1:0;s.syn+=(p.fl&2)?1:0;s.rst+=(p.fl&4)?1:0;s.psh+=(p.fl&8)?1:0;s.ack+=(p.fl&16)?1:0;s.ece+=(p.fl&64)?1:0;s.cwr+=(p.fl&128)?1:0;
    s.http+=p.http;s.https+=p.https;s.dns+=p.dns;s.telnet+=p.telnet;s.smtp+=p.smtp;s.ssh+=p.ssh;s.irc+=p.irc;
    s.tcp+=p.tcp;s.udp+=p.udp;s.dhcp+=p.dhcp;s.arp+=p.arp;s.icmp+=p.icmp;s.igmp+=p.igmp;s.ip+=p.ip;s.llc+=p.llc;
    s.ipLen+=p.ipLen;s.len+=p.len;if(p.len<mn)mn=p.len;if(p.len>mx)mx=p.len;
  }
  var avg=s.len/n,v=0;for(i=0;i<n;i++){k=w[i].len-avg;v+=k*k}v/=n;
  var dur=w[n-1].t-w[0].t,rate=dur>0?(n-1)/dur:0,iat=n>1?dur/(n-1):0;
  return[s.hdr/n,s.proto/n,s.ttl/n,rate,
    s.fin/n,s.syn/n,s.rst/n,s.psh/n,s.ack/n,s.ece/n,s.cwr/n,
    s.ack,s.syn,s.fin,s.rst,
    s.http/n,s.https/n,s.dns/n,s.telnet/n,s.smtp/n,s.ssh/n,s.irc/n,
    s.tcp/n,s.udp/n,s.dhcp/n,s.arp/n,s.icmp/n,s.igmp/n,s.ip/n,s.llc/n,
    s.len,mn,mx,avg,Math.sqrt(v),s.ipLen/n,iat,n,v];
}

/* thông tin để người dùng tìm lại cửa sổ trong Wireshark, kèm một nhận xét theo luật đơn giản (không phải kết quả của mô hình) */
function windowMeta(w){
  var n=w.length,i,p,tcp=0,udp=0,icmp=0,arp=0,syn=0,rst=0,port=0;
  for(i=0;i<n;i++){p=w[i];tcp+=p.tcp;udp+=p.udp;icmp+=p.icmp;arp+=p.arp;
    if((p.fl&2)&&!(p.fl&16))syn++;if(p.fl&4)rst++;
    if(!port&&(p.tcp||p.udp))port=Math.min(p.sp,p.dp)||Math.max(p.sp,p.dp)}
  var proto="Khác",best=0;
  if(tcp>best){best=tcp;proto="TCP"+(port?"/"+port:"")}
  if(udp>best){best=udp;proto="UDP"+(port?"/"+port:"")}
  if(icmp>best){best=icmp;proto="ICMP"}
  if(arp>best){best=arp;proto="ARP"}
  var dur=w[n-1].t-w[0].t,rate=dur>0?(n-1)/dur:1e9,hint;
  if(syn/n>=0.5)hint="Nhiều gói SYN (giống quét cổng hoặc SYN flood)";
  else if(rst/n>=0.3)hint="Nhiều gói RST (giống quét cổng)";
  else if(icmp/n>=0.5)hint=(/^fe80:/i.test(w[0].s)||/^ff[0-9a-f]{2}:/i.test(w[0].d))?"ICMPv6 trong mạng nội bộ (thường bình thường, ví dụ dò tìm máy lân cận)":"Nhiều gói ICMP (giống ping flood hoặc dò mạng)";
  else if(arp/n>=0.5)hint="Nhiều gói ARP (giống giả mạo ARP)";
  else if(udp/n>=0.8&&rate>=100)hint="Gói UDP dồn dập (giống UDP flood)";
  else if(tcp/n>=0.8&&rate>=500)hint="Gói TCP dồn dập (giống DoS)";
  else hint="Chưa thấy dấu hiệu rõ";
  return{a:w[0].s||"-",b:w[0].d||"-",p1:w[0].no,p2:w[n-1].no,proto:proto,hint:hint};
}
/* đọc file theo luồng, mỗi lần trả một đợt các dòng đặc trưng */
async function* rows(file,win,st){
  var rd=file.stream().getReader(),buf=new Uint8Array(0),pos=0,eof=false;
  async function fill(n){
    while(buf.length-pos<n){
      if(eof)return false;
      var r=await rd.read();
      if(r.done){eof=true;return buf.length-pos>=n}
      st.bytes+=r.value.length;
      var nb=new Uint8Array(buf.length-pos+r.value.length);
      nb.set(buf.subarray(pos));nb.set(r.value,buf.length-pos);buf=nb;pos=0;
    }
    return true;
  }
  function u32(o,le){var a=buf[pos+o],b=buf[pos+o+1],c=buf[pos+o+2],d=buf[pos+o+3];
    return le?((d<<24)|(c<<16)|(b<<8)|a)>>>0:((a<<24)|(b<<16)|(c<<8)|d)>>>0}
  function u16(o,le){var a=buf[pos+o],b=buf[pos+o+1];return le?((b<<8)|a):((a<<8)|b)}

  var flows=new Map(),out=[],ln=[],mt=[],wi=0;
  function add(data,link,t){
    st.packets++;
    var p=dissect(data,link,t);if(!p){st.skipped++;return}
    p.no=st.packets;
    var w=flows.get(p.key);if(!w){w=[];flows.set(p.key,w)}
    w.push(p);
    if(w.length>=win){flows.delete(p.key);out.push(windowRow(w));mt.push(windowMeta(w));ln.push(++wi)}
    if(flows.size>200000)flows.clear();
  }

  if(!(await fill(24)))throw new Error("File quá ngắn, không phải file PCAP.");
  var magic=u32(0,false);
  if(magic===0x0a0d0d0a){ /* pcapng */
    var le=true,ifs=[];
    while(await fill(12)){
      var type=u32(0,le);
      if(type===0x0a0d0d0a){le=u32(8,true)===0x1a2b3c4d;ifs=[];type=u32(0,le)}
      var tot=u32(4,le);
      if(tot<12||tot>64*1024*1024)throw new Error("File pcapng bị lỗi định dạng.");
      if(!(await fill(tot)))break;
      if(type===1){
        var res=1e-6,q=16,end=tot-4;
        while(q+4<=end){
          var code=u16(q,le),olen=u16(q+2,le);
          if(code===0)break;
          if(code===9&&olen>=1){var v=buf[pos+q+4];res=(v&0x80)?Math.pow(2,-(v&0x7f)):Math.pow(10,-v)}
          q+=4+((olen+3)&~3);
        }
        ifs.push({link:u16(8,le),res:res});
      }else if(type===6){
        var ifc=ifs[u32(8,le)]||ifs[0]||{link:1,res:1e-6};
        var cap=u32(20,le),ts=(u32(12,le)*4294967296+u32(16,le))*ifc.res;
        if(28+cap<=tot)add(buf.subarray(pos+28,pos+28+cap),ifc.link,ts);
      }
      pos+=tot;
      if(out.length>=BATCH){yield{rows:out,ln:ln,meta:mt};out=[];ln=[];mt=[]}
    }
  }else{ /* pcap cổ điển */
    var little=(magic===0xd4c3b2a1||magic===0x4d3cb2a1),nano=(magic===0xa1b23c4d||magic===0x4d3cb2a1);
    if(!(little||magic===0xa1b2c3d4||nano))throw new Error("Không nhận ra định dạng PCAP.");
    var link=u32(20,little)&0xffff;pos+=24;
    while(await fill(16)){
      var incl=u32(8,little);
      if(incl>16*1024*1024)throw new Error("File PCAP bị lỗi định dạng.");
      if(!(await fill(16+incl)))break;
      var t=u32(0,little)+u32(4,little)/(nano?1e9:1e6);
      add(buf.subarray(pos+16,pos+16+incl),link,t);
      pos+=16+incl;
      if(out.length>=BATCH){yield{rows:out,ln:ln,meta:mt};out=[];ln=[];mt=[]}
    }
  }
  if(out.length)yield{rows:out,ln:ln,meta:mt};
}

window.PCAP={isMagic:isMagic,rows:rows,dissect:dissect,windowRow:windowRow};
})();