/* app.js - giao diện FL-IDS Monitor. Chạy hoàn toàn trong trình duyệt, không cần máy chủ hay Python. */
(function () {
"use strict";
const C = window.FLIDS;
const DATA = window.FLIDS_DATA || { meta: {}, results: {}, loss: {}, models: {}, scaler: null, sample: null };
const META = DATA.meta || {};
const G = C.GROUPS;
const AGG = { FedAvg: "FedAvg", TrimmedMean: "Trimmed Mean" };
const COUNTS = META.counts || {};
const $ = (s, r) => (r || document).querySelector(s);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const p1 = x => (100 * x).toFixed(1);
const nf = x => Number(x).toLocaleString("en-US");
const hasScaler = () => !!(DATA.scaler && DATA.scaler.mean);
const nModels = () => Object.keys(DATA.models || {}).length;
const hasModels = () => hasScaler() && nModels() > 0;
const rkey = (a, m) => `${a}|${m}`;
const R = (a, m, f, g) => { const r = DATA.results[rkey(a, m)]; return r && r[f] && r[f][g] ? r[f][g] : null; };
const entName = (a, m) => a === "FedAvg" ? (m === 0 ? "FedAvg, không tấn công" : `FedAvg, ${m}% độc hại`) : `Trimmed Mean, ${m}% độc hại`;
const COL = { clean: "var(--s1)", fa: "var(--s2)", tm: "var(--s3)" };

/* ---------- tooltip ---------- */
const tip = $("#tip");
document.addEventListener("mouseover", e => {
  const t = e.target.closest("[data-tip]");
  if (!t) { tip.style.display = "none"; return; }
  tip.innerHTML = t.getAttribute("data-tip"); tip.style.display = "block";
});
document.addEventListener("mousemove", e => {
  if (tip.style.display === "none") return;
  const w = tip.offsetWidth, h = tip.offsetHeight;
  let x = e.clientX + 14, y = e.clientY + 14;
  if (x + w > innerWidth - 8) x = e.clientX - w - 14;
  if (y + h > innerHeight - 8) y = e.clientY - h - 14;
  tip.style.left = x + "px"; tip.style.top = y + "px";
});
document.addEventListener("scroll", () => { tip.style.display = "none"; }, true);

/* ---------- biểu đồ SVG ---------- */
function legend(items) {
  return `<div class="legend">${items.map(i => `<span><i class="${i.line ? "line" : ""}" style="background:${i.color}"></i>${esc(i.name)}</span>`).join("")}</div>`;
}
function barChart(series, o) {
  o = o || {};
  const W = 760, H = o.h || 300, m = { l: 42, r: 8, t: 12, b: 36 }, pw = W - m.l - m.r, ph = H - m.t - m.b;
  const gw = pw / G.length, k = series.length, bw = Math.min(26, (gw - 20) / k - 2);
  const Y = v => m.t + ph * (1 - v);
  let s = `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(o.label || "Biểu đồ Recall theo nhóm")}">`;
  for (let t = 0; t <= 4; t++) {
    const v = t / 4;
    s += `<line class="${t ? "grid" : "axis"}" x1="${m.l}" x2="${W - m.r}" y1="${Y(v)}" y2="${Y(v)}"/><text x="${m.l - 7}" y="${Y(v) + 4}" text-anchor="end">${t * 25}%</text>`;
  }
  G.forEach((g, gi) => {
    const x0 = m.l + gi * gw + (gw - (k * bw + (k - 1) * 2)) / 2;
    let tp = `<b>${esc(g)}</b>` + (COUNTS[g] ? ` <span style="opacity:.7">(${nf(COUNTS[g])} mẫu thi)</span>` : "");
    series.forEach((se, si) => {
      const v = se.vals[gi]; if (v == null) return;
      const x = x0 + si * (bw + 2), y = Y(v), h = Math.max(ph - (y - m.t), 0), r = Math.min(4, h / 2);
      s += `<path d="M${x},${y + h} L${x},${y + r} Q${x},${y} ${x + r},${y} L${x + bw - r},${y} Q${x + bw},${y} ${x + bw},${y + r} L${x + bw},${y + h} Z" fill="${se.color}"/>`;
      const e = se.errs && se.errs[gi];
      if (e) { const cx = x + bw / 2, y1 = Y(Math.min(v + e, 1)), y2 = Y(Math.max(v - e, 0));
        s += `<path d="M${cx},${y1} V${y2} M${cx - 3},${y1} H${cx + 3} M${cx - 3},${y2} H${cx + 3}" stroke="var(--ink)" stroke-width="1.3" fill="none"/>`; }
      tp += `<br><span style="color:${se.color === "var(--s1)" ? "#7db8f5" : se.color === "var(--s2)" ? "#ffa270" : "#4fe0c0"}">●</span> ${esc(se.name)}: <b>${p1(v)}%</b>${e != null ? ` ± ${p1(e)}` : ""}`;
    });
    s += `<text x="${m.l + gi * gw + gw / 2}" y="${H - 12}" text-anchor="middle" class="lbl">${esc(g)}</text>`;
    s += `<rect class="hit" x="${m.l + gi * gw}" y="${m.t}" width="${gw}" height="${ph + 20}" data-tip="${esc(tp)}"/>`;
  });
  return s + "</svg>";
}
function dumbbell(rows, names, colors) { // rows: [{g, vals:[v1,v2,v3], tip}]
  const W = 760, rh = 38, top = 8, lx = 112, x0 = 122, x1 = 740, H = top + rows.length * rh + 26;
  const X = v => x0 + (x1 - x0) * v;
  let s = `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Recall theo nhóm: so sánh ba cấu hình">`;
  [0, .25, .5, .75, 1].forEach(t => { s += `<line class="grid" x1="${X(t)}" x2="${X(t)}" y1="${top}" y2="${H - 22}"/><text x="${X(t)}" y="${H - 6}" text-anchor="middle">${t * 100}%</text>`; });
  rows.forEach((r, i) => {
    const y = top + i * rh + rh / 2, v = r.vals.filter(x => x != null), lo = Math.min(...v), hi = Math.max(...v);
    s += `<text x="${lx}" y="${y + 4}" text-anchor="end" class="lbl">${esc(r.g)}</text>`;
    s += `<line x1="${X(lo)}" x2="${X(hi)}" y1="${y}" y2="${y}" stroke="var(--ink-2)" stroke-opacity=".45" stroke-width="3" stroke-linecap="round"/>`;
    r.vals.forEach((val, j) => { if (val != null) s += `<circle cx="${X(val)}" cy="${y}" r="6.5" fill="${colors[j]}" stroke="var(--surface)" stroke-width="2"/>`; });
    s += `<rect class="hit" x="0" y="${y - rh / 2}" width="${W}" height="${rh}" data-tip="${esc(r.tip)}"/>`;
  });
  return s + "</svg>";
}
function lineChart(series, o) {
  o = o || {};
  const W = 760, H = o.h || 260, m = { l: 46, r: 14, t: 12, b: 34 }, pw = W - m.l - m.r, ph = H - m.t - m.b, N = o.n || 30;
  const all = series.flatMap(s => s.vals);
  let lo = Math.min(...all), hi = Math.max(...all);
  lo = Math.max(0, Math.floor((lo - 0.02) * 20) / 20); hi = Math.ceil((hi + 0.02) * 20) / 20;
  const X = i => m.l + pw * (N === 1 ? 0 : i / (N - 1)), Y = v => m.t + ph * (1 - (v - lo) / (hi - lo));
  let s = `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(o.label || "Loss theo vòng")}">`;
  for (let t = 0; t <= 4; t++) { const v = lo + (hi - lo) * t / 4;
    s += `<line class="${t ? "grid" : "axis"}" x1="${m.l}" x2="${W - m.r}" y1="${Y(v)}" y2="${Y(v)}"/><text x="${m.l - 7}" y="${Y(v) + 4}" text-anchor="end">${v.toFixed(2)}</text>`; }
  (N <= 12 ? Array.from({ length: N }, (_, i) => i + 1) : [1, 5, 10, 15, 20, 25, 30]).filter(r => r <= N).forEach(r => { s += `<text x="${X(r - 1)}" y="${H - 12}" text-anchor="middle">${r}</text>`; });
  s += `<text x="${m.l + pw / 2}" y="${H - 0}" text-anchor="middle" style="font-size:11px">vòng</text>`;
  const upto = o.upto == null ? N : o.upto;
  series.forEach(se => {
    const pts = se.vals.slice(0, upto); if (!pts.length) return;
    s += `<path d="${pts.map((v, i) => (i ? "L" : "M") + X(i).toFixed(1) + "," + Y(v).toFixed(1)).join(" ")}" fill="none" stroke="${se.color}" stroke-width="${se.w || 2}" stroke-linejoin="round" stroke-linecap="round" ${se.dash ? 'stroke-dasharray="5 4"' : ""}/>`;
    const i = pts.length - 1; s += `<circle cx="${X(i)}" cy="${Y(pts[i])}" r="4.5" fill="${se.color}" stroke="var(--surface)" stroke-width="2"/>`;
  });
  for (let i = 0; i < Math.max(upto, 1) && i < N; i++) {
    let tp = `<b>Vòng ${i + 1}</b>`; series.forEach(se => { if (se.vals[i] != null && i < upto) tp += `<br>${esc(se.name)}: <b>${se.vals[i].toFixed(4)}</b>`; });
    s += `<rect class="hit" x="${X(i) - pw / N / 2}" y="${m.t}" width="${pw / N}" height="${ph}" data-tip="${esc(tp)}"/>`;
  }
  return s + "</svg>";
}
function histChart(bins, edges, series, thr) {
  const W = 760, H = 230, m = { l: 46, r: 10, t: 12, b: 34 }, pw = W - m.l - m.r, ph = H - m.t - m.b;
  const lo = edges[0], hi = edges[edges.length - 1], X = v => m.l + pw * (v - lo) / (hi - lo);
  const tot = bins[0].map((_, i) => bins.reduce((a, b) => a + b[i], 0)), mx = Math.max(...tot, 1);
  const Y = v => m.t + ph * (1 - Math.sqrt(v / mx)); // trục căn bậc hai để thấy cả cột thấp
  let s = `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Phân bố điểm dự đoán và ngưỡng phát hiện">`;
  [0, .25, .5, 1].forEach(t => { const v = t * t * mx; s += `<line class="${t ? "grid" : "axis"}" x1="${m.l}" x2="${W - m.r}" y1="${Y(v)}" y2="${Y(v)}"/><text x="${m.l - 7}" y="${Y(v) + 4}" text-anchor="end">${nf(Math.round(v))}</text>`; });
  const ticks = 6; for (let t = 0; t <= ticks; t++) { const v = lo + (hi - lo) * t / ticks; s += `<text x="${X(v)}" y="${H - 14}" text-anchor="middle">${v.toFixed(1)}</text>`; }
  tot.forEach((_, i) => {
    let acc = 0; const x = X(edges[i]), w = Math.max(X(edges[i + 1]) - X(edges[i]) - 1.5, 1);
    series.forEach((se, si) => { const c = bins[si][i]; if (!c) return; const y1 = Y(acc + c), y2 = Y(acc); acc += c;
      s += `<rect x="${x}" y="${y1}" width="${w}" height="${Math.max(y2 - y1 - (si ? 1.5 : 0), .5)}" fill="${se.color}"/>`; });
    const tp = `<b>Điểm ${edges[i].toFixed(1)} đến ${edges[i + 1].toFixed(1)}</b>` + series.map((se, si) => `<br>${esc(se.name)}: <b>${nf(bins[si][i])}</b>`).join("");
    s += `<rect class="hit" x="${x}" y="${m.t}" width="${w + 1.5}" height="${ph}" data-tip="${esc(tp)}"/>`;
  });
  if (thr >= lo && thr <= hi) s += `<line x1="${X(thr)}" x2="${X(thr)}" y1="${m.t}" y2="${m.t + ph}" stroke="var(--bad)" stroke-width="2" stroke-dasharray="5 4"/><text x="${X(thr) + 5}" y="${m.t + 11}" style="fill:var(--bad);font-weight:600">ngưỡng ${thr.toFixed(2)}</text>`;
  s += `<text x="${m.l + pw / 2}" y="${H}" text-anchor="middle" style="font-size:11px">điểm dự đoán (logit); cột lấy căn bậc hai theo số mẫu</text>`;
  return s + "</svg>";
}

/* ---------- trạng thái & điều hướng ---------- */
const S = {
  page: "overview",
  cmp: { fpr: "0.01", mal: 30 },
  det: { agg: "TrimmedMean", mal: 30, seed: (META.seeds || [42])[0], fpr: "0.01", raw: null, res: null, pg: 0, filter: "all", sort: "file", sel: null, err: "" },
  sim: { agg: "TrimmedMean", mal: 30, t: 0, playing: false, speed: 1, timer: null },
  learn: { agg: "FedAvg", baseAgg: "FedAvg", baseMal: 0, baseSeed: (META.seeds || [42])[0], fpr: "0.01", clients: 10, malicious: 0, rounds: 5, ds: null, running: false, cancel: false, out: null, err: "", prog: null }
};
const PAGES = [
  ["overview", "Tổng quan", '<path d="M3 12l9-8 9 8M5 10v10h14V10"/>'],
  ["detect", "Phát hiện lưu lượng", '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>'],
  ["sim", "Mô phỏng học liên kết", '<circle cx="12" cy="12" r="3"/><circle cx="4.5" cy="5" r="2"/><circle cx="19.5" cy="5" r="2"/><circle cx="4.5" cy="19" r="2"/><circle cx="19.5" cy="19" r="2"/><path d="M6 6.5l4 3.5M18 6.5l-4 3.5M6 17.5l4-3.5M18 17.5l-4-3.5"/>'],
  ["compare", "Đánh giá và so sánh", '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>'],
  ["learn", "Dữ liệu mới và học thêm", '<path d="M12 3v12M7 10l5 5 5-5M4 20h16"/>']
];
function go(p) { stopSim(); S.page = p; try { history.replaceState(null, "", "#" + p); } catch (e) {} render(); $("#view").focus({ preventScroll: true }); window.scrollTo(0, 0); }
function drawNav() {
  $("#nav").innerHTML = PAGES.map(([id, name, ic]) => `<button data-go="${id}" ${S.page === id ? 'aria-current="page"' : ""}><svg viewBox="0 0 24 24" aria-hidden="true">${ic}</svg>${name}</button>`).join("");
  const ok = hasModels();
  $("#railFoot").innerHTML = `<span class="dot ${ok ? "on" : ""}"></span>${ok ? `Đã nạp ${nModels()} mô hình` : "Chưa nạp mô hình"}<br><span style="opacity:.8">${META.source === "export" ? "Số liệu lấy từ file xuất của đồ án" : "Số liệu từ bảng kết quả đã chạy"}</span><button id="themeBtn" type="button">Đổi giao diện sáng/tối</button>`;
}
document.addEventListener("click", e => {
  const g = e.target.closest("[data-go]"); if (g) { go(g.getAttribute("data-go")); return; }
  if (e.target.id === "themeBtn") { const r = document.documentElement, cur = r.getAttribute("data-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"); r.setAttribute("data-theme", cur === "dark" ? "light" : "dark"); }
});
function seg(id, opts, cur) { return `<div class="seg" id="${id}" role="group">${opts.map(([v, l]) => `<button type="button" data-v="${v}" aria-pressed="${String(v) === String(cur)}">${l}</button>`).join("")}</div>`; }
function bindSeg(id, fn) { const el = $("#" + id); if (!el) return; el.addEventListener("click", e => { const b = e.target.closest("button[data-v]"); if (b) fn(b.getAttribute("data-v")); }); }
function noModelNote() {
  return `<div class="note warn"><b>Chưa có mô hình để chạy trong trình duyệt.</b> File <code>data.js</code> hiện chỉ chứa bảng kết quả. Chạy <code>python export_for_web.py</code> trong thư mục đồ án một lần để xuất 24 mô hình và bộ chuẩn hóa, rồi tải lại trang. Xem <code>HUONG_DAN.txt</code>.</div>`;
}

/* ---------- trang 1: tổng quan ---------- */
function pageOverview() {
  const fpr = "0.01", m = 30;
  const have = R("FedAvg", 0, fpr, "DDoS") && R("FedAvg", m, fpr, "DDoS") && R("TrimmedMean", m, fpr, "DDoS");
  let hero = "";
  if (have) {
    const rows = G.map(g => { const a = R("FedAvg", 0, fpr, g)[0], b = R("FedAvg", m, fpr, g)[0], c = R("TrimmedMean", m, fpr, g)[0];
      return { g, vals: [a, b, c], tip: `<b>${g}</b><br>FedAvg, không tấn công: <b>${p1(a)}%</b><br>FedAvg, ${m}% độc hại: <b>${p1(b)}%</b><br>Trimmed Mean, ${m}% độc hại: <b>${p1(c)}%</b>` }; });
    const drop = rows.map(r => ({ g: r.g, d: r.vals[0] - r.vals[1], r })).sort((x, y) => y.d - x.d)[0];
    const low = rows.filter(r => r.vals[0] < 0.5).map(r => r.g);
    hero = `<div class="card"><header><h2>Recall theo nhóm khi 30% client bị đầu độc, FPR 1%</h2>
      <p>${esc(drop.g)} mất nhiều nhất khi dùng FedAvg (${p1(drop.r.vals[0])}% xuống ${p1(drop.r.vals[1])}%); Trimmed Mean đưa về ${p1(drop.r.vals[2])}%.
      ${low.length ? `${esc(low.join(", "))} chỉ phát hiện dưới 50% ngay cả khi không bị tấn công.` : ""}</p></header>
      ${legend([{ name: "FedAvg, không tấn công", color: COL.clean }, { name: "FedAvg, 30% độc hại", color: COL.fa }, { name: "Trimmed Mean, 30% độc hại", color: COL.tm }])}
      ${dumbbell(rows, null, [COL.clean, COL.fa, COL.tm])}</div>`;
  }
  const cnt = COUNTS, tot = G.reduce((a, g) => a + (cnt[g] || 0), 0) + (cnt.Benign || 0);
  return `<h1>Tổng quan</h1><p class="lede">Hệ thống phát hiện xâm nhập (IDS) cho IoT học bằng học liên kết trên CIC-IoT2023. Ứng dụng này cho thử phát hiện, quan sát quá trình học, so sánh FedAvg với Trimmed Mean khi có client đổi nhãn, và nạp dữ liệu mới để học thêm.</p>
  ${hero}
  <div class="stats">
    <div class="stat"><b>${META.clients || 10}</b><span>client học cục bộ</span></div>
    <div class="stat"><b>7</b><span>nhóm tấn công + Benign</span></div>
    <div class="stat"><b>${META.rounds || 30}</b><span>vòng học liên kết</span></div>
    <div class="stat"><b>${(META.seeds || [1, 2, 3]).length} seed</b><span>cho mỗi cấu hình</span></div>
    <div class="stat"><b>${nModels() || 24}</b><span>${nModels() ? "mô hình đã nạp" : "mô hình (chưa nạp)"}</span></div>
    <div class="stat"><b>${tot ? nf(tot) : "11,118"}</b><span>mẫu trong tập thi sạch</span></div>
  </div>
  <div class="grid g2">
  <div class="card"><header><h2>Cách hệ thống hoạt động</h2><p>Mô hình chung được học mà không gom dữ liệu thô về một nơi.</p></header>
    <ol class="flow" style="padding:0;grid-template-columns:1fr">
      <li><b>Client học cục bộ</b><span>10 client, mỗi client huấn luyện MLP 39-64-32-1 trên dữ liệu của mình.</span></li>
      <li><b>Client độc hại đổi nhãn</b><span>1, 2 hoặc 3 client đổi toàn bộ nhãn Attack thành Benign.</span></li>
      <li><b>Máy chủ gộp tham số</b><span>FedAvg lấy trung bình; Trimmed Mean bỏ các giá trị lớn nhất và nhỏ nhất ở từng tham số.</span></li>
      <li><b>Chọn ngưỡng trên Benign riêng</b><span>Ngưỡng cố định mức cảnh báo nhầm (FPR) 1% hoặc 5%, nên các mô hình so sánh công bằng.</span></li>
      <li><b>Cảnh báo</b><span>Điểm cao hơn ngưỡng thì báo Attack, ngược lại là Benign.</span></li>
    </ol></div>
  <div class="card"><header><h2>Phạm vi của phiên bản đồ án</h2><p>Để nói đúng những gì sản phẩm làm được.</p></header>
    <h3>Đã có</h3>
    <ul class="small" style="margin:4px 0 12px;padding-left:18px"><li>Nạp CSV theo định dạng CIC-IoT2023 và phân loại Benign/Attack</li><li>Chọn bộ gộp, tỉ lệ client độc hại, seed, mức FPR</li><li>Recall 7 nhóm, số mẫu bỏ sót, chênh lệch sau phòng thủ</li><li>Học thêm từ CSV có nhãn rồi so sánh trước/sau</li></ul>
    <h3>Chưa có</h3>
    <ul class="small" style="margin:4px 0 0;padding-left:18px"><li>Bắt gói tin trực tiếp, giám sát 24/7</li><li>Tự xác định IP thủ phạm hoặc tự chặn kết nối</li><li>Phân loại đúng tên nhóm tấn công (mô hình chỉ có hai lớp Benign/Attack; nhóm chỉ dùng để thống kê khi file có nhãn)</li></ul>
  </div></div>
  <div style="display:flex;gap:10px;flex-wrap:wrap"><button class="btn primary" data-go="detect">Thử phát hiện lưu lượng</button><button class="btn" data-go="compare">Xem so sánh FedAvg và Trimmed Mean</button></div>`;
}

/* ---------- trang 4: đánh giá và so sánh ---------- */
function pageCompare() {
  const c = S.cmp, f = c.fpr, m = c.mal;
  const ok = R("FedAvg", 0, f, "DDoS") && R("FedAvg", m, f, "DDoS") && R("TrimmedMean", m, f, "DDoS");
  let body = "";
  if (!ok) body = `<div class="note warn">Chưa có số liệu cho cấu hình này.</div>`;
  else {
    const get = (a, mm, g) => R(a, mm, f, g);
    const rows = G.map(g => {
      const cl = get("FedAvg", 0, g), fa = get("FedAvg", m, g), tm = get("TrimmedMean", m, g), n = COUNTS[g] || 0;
      return { g, n, cl, fa, tm, d: tm[0] - fa[0], dropFA: cl[0] - fa[0], missFA: Math.round((1 - fa[0]) * n), missTM: Math.round((1 - tm[0]) * n), sig: Math.abs(tm[0] - fa[0]) > Math.max(fa[1], tm[1]) };
    });
    const worst = [...rows].sort((a, b) => b.dropFA - a.dropFA)[0], best = [...rows].sort((a, b) => b.d - a.d)[0], still = [...rows].sort((a, b) => b.missTM - a.missTM)[0];
    const unsure = rows.filter(r => !r.sig && Math.abs(r.d) >= 0.0005).map(r => r.g);
    const chart = barChart([
      { name: entName("FedAvg", 0), color: COL.clean, vals: rows.map(r => r.cl[0]), errs: rows.map(r => r.cl[1]) },
      { name: entName("FedAvg", m), color: COL.fa, vals: rows.map(r => r.fa[0]), errs: rows.map(r => r.fa[1]) },
      { name: entName("TrimmedMean", m), color: COL.tm, vals: rows.map(r => r.tm[0]), errs: rows.map(r => r.tm[1]) }]);
    const sign = x => (x >= 0 ? "+" : "") + (100 * x).toFixed(1);
    body = `<div class="card"><header><h2>Điểm nhấn ở FPR ${100 * f}% với ${m}% client độc hại</h2></header>
      <ul style="margin:0;padding-left:18px">
        <li><b>${esc(worst.g)}</b> giảm nhiều nhất dưới FedAvg: ${p1(worst.cl[0])}% xuống ${p1(worst.fa[0])}% (${sign(-worst.dropFA)} điểm %).</li>
        <li>Trimmed Mean phục hồi nhiều nhất ở <b>${esc(best.g)}</b>: ${sign(best.d)} điểm % so với FedAvg.</li>
        <li>Sau phòng thủ, <b>${esc(still.g)}</b> vẫn bỏ sót nhiều nhất: ${nf(still.missTM)} / ${nf(still.n)} mẫu (Recall ${p1(still.tm[0])}%).</li>
        ${unsure.length ? `<li class="muted">Chênh lệch ở ${esc(unsure.join(", "))} nhỏ hơn độ lệch chuẩn giữa 3 seed, chưa đủ để kết luận Trimmed Mean tốt hơn.</li>` : ""}
      </ul></div>
      <div class="card"><header><h2>Recall theo nhóm tấn công</h2><p>Thanh lỗi là độ lệch chuẩn của 3 seed. Rê chuột lên từng nhóm để xem số liệu.</p></header>
      ${legend([{ name: entName("FedAvg", 0), color: COL.clean }, { name: entName("FedAvg", m), color: COL.fa }, { name: entName("TrimmedMean", m), color: COL.tm }])}${chart}</div>
      <div class="card"><header><h2>Bảng so sánh</h2><p>Recall là trung bình ± độ lệch chuẩn của 3 seed. Chênh lệch tính bằng điểm phần trăm trên số liệu chưa làm tròn.</p></header><div class="tw"><table>
        <thead><tr><th>Nhóm</th><th>Số mẫu thi</th><th>FedAvg sạch</th><th>FedAvg ${m}%</th><th>Trimmed Mean ${m}%</th><th>TM − FedAvg</th><th>Bỏ sót FedAvg</th><th>Bỏ sót TM</th></tr></thead><tbody>
        ${rows.map(r => `<tr><td>${esc(r.g)}</td><td>${nf(r.n)}</td><td>${p1(r.cl[0])} ± ${p1(r.cl[1])}</td><td>${p1(r.fa[0])} ± ${p1(r.fa[1])}</td><td>${p1(r.tm[0])} ± ${p1(r.tm[1])}</td><td class="${r.d > 0.0005 ? "pos" : r.d < -0.0005 ? "neg" : ""}">${sign(r.d)}</td><td>${nf(r.missFA)}</td><td>${nf(r.missTM)}</td></tr>`).join("")}
        </tbody></table></div><p class="small muted" style="margin:10px 0 0">Số mẫu bỏ sót = (1 − Recall) × số mẫu thi của nhóm, làm tròn.</p></div>`;
    body += matrix(f);
  }
  return `<h1>Đánh giá và so sánh</h1><p class="lede">So sánh ở cùng mức cảnh báo nhầm (FPR), nên khác biệt giữa các mô hình không đến từ việc báo động nhiều hay ít hơn.</p>
  <div class="controls"><div class="field"><span class="lab">Mức FPR cố định</span>${seg("cFpr", [["0.01", "1%"], ["0.05", "5%"]], f)}</div>
  <div class="field"><span class="lab">Tỉ lệ client độc hại</span>${seg("cMal", [[10, "10%"], [20, "20%"], [30, "30%"]], m)}</div></div>${body}`;
}
function matrix(f) {
  const cfg = [["FedAvg", 0], ["TrimmedMean", 0], ["FedAvg", 10], ["TrimmedMean", 10], ["FedAvg", 20], ["TrimmedMean", 20], ["FedAvg", 30], ["TrimmedMean", 30]].filter(([a, m]) => R(a, m, f, "DDoS"));
  if (!cfg.length) return "";
  const cell = v => `<td style="background:color-mix(in srgb,var(--s1) ${Math.round(v * 55)}%,var(--surface))">${p1(v)}</td>`;
  return `<div class="card"><header><h2>Toàn bộ 8 cấu hình, FPR ${100 * f}%</h2><p>Recall (%) trung bình 3 seed; cột cuối là FPR thực đo trên tập thi, phải gần ${100 * f}% thì phép so sánh mới công bằng.</p></header><div class="tw"><table>
  <thead><tr><th>Cấu hình</th>${G.map(g => `<th>${g}</th>`).join("")}<th>FPR thực</th></tr></thead><tbody>
  ${cfg.map(([a, m]) => { const fp = R(a, m, f, "Benign"); return `<tr><td>${esc(entName(a, m))}</td>${G.map(g => cell(R(a, m, f, g)[0])).join("")}<td>${fp ? p1(fp[0]) + "%" : "-"}</td></tr>`; }).join("")}
  </tbody></table></div></div>`;
}
function bindCompare() {
  bindSeg("cFpr", v => { S.cmp.fpr = v; render(); });
  bindSeg("cMal", v => { S.cmp.mal = +v; render(); });
}

/* ---------- trang 2: phát hiện lưu lượng ---------- */
const vecCache = {};
function getModel(agg, mal, seed) {
  const k = `${agg}|${mal}|${seed}`, m = DATA.models[k]; if (!m) return null;
  if (!vecCache[k]) vecCache[k] = C.b64ToF32(m.w);
  return { vec: vecCache[k], thr: m.thr, key: k };
}
function seedOptions(cur) { return (META.seeds || [42]).map(s => `<option value="${s}" ${String(s) === String(cur) ? "selected" : ""}>${s}</option>`).join(""); }
function modelPicker(p, st) {
  return `<div class="field"><span class="lab">Bộ gộp</span>${seg(p + "Agg", [["FedAvg", "FedAvg"], ["TrimmedMean", "Trimmed Mean"]], st.agg)}</div>
  <div class="field"><span class="lab">Client độc hại khi huấn luyện</span>${seg(p + "Mal", [[0, "0%"], [10, "10%"], [20, "20%"], [30, "30%"]], st.mal)}</div>
  <div class="field"><label for="${p}Seed">Seed</label><select id="${p}Seed">${seedOptions(st.seed)}</select></div>
  <div class="field"><span class="lab">Mức FPR cố định</span>${seg(p + "Fpr", [["0.01", "1%"], ["0.05", "5%"]], st.fpr)}</div>`;
}
function pageDetect() {
  const d = S.det;
  if (!hasModels()) return `<h1>Phát hiện lưu lượng mạng</h1><p class="lede">Nạp file CSV lưu lượng, chọn mô hình đã huấn luyện, nhận cảnh báo Benign/Attack cho từng dòng.</p>${noModelNote()}`;
  return `<h1>Phát hiện lưu lượng mạng</h1><p class="lede">Nạp file CSV theo định dạng CIC-IoT2023 (39 đặc trưng). Mỗi dòng đi qua mô hình đã chọn, điểm cao hơn ngưỡng sẽ bị cảnh báo. Dữ liệu được xử lý ngay trong trình duyệt, không gửi đi đâu.</p>
  <div class="card"><div class="controls" style="margin-bottom:6px">${modelPicker("d", d)}</div>
  <label class="drop" id="drop"><input type="file" id="dFile" accept=".csv,text/csv"><b>Chọn file CSV hoặc kéo thả vào đây</b><span class="muted small">Cột nhãn (label, group hoặc type) là tùy chọn; nếu có, ứng dụng sẽ báo đúng/sai và Recall theo nhóm.</span></label>
  <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:12px;align-items:center">
   <button class="btn" id="dSample" ${DATA.sample ? "" : "disabled"}>Dùng CSV mẫu có sẵn</button>
   <a class="small" href="sample_traffic.csv" download>Tải sample_traffic.csv (khoảng 2.000 dòng)</a></div>
  ${d.err ? `<div class="note bad" style="margin:12px 0 0">${d.err}</div>` : ""}</div>
  <div id="dRes"></div>`;
}
async function loadCSVText(text, name) {
  const d = S.det; d.err = "";
  try {
    const pr = C.parseCSV(text), mc = C.mapColumns(pr.header);
    if (mc.missing.length) { d.err = `<b>File thiếu ${mc.missing.length} cột đặc trưng:</b> ${esc(mc.missing.slice(0, 8).join(", "))}${mc.missing.length > 8 ? "..." : ""}. Mô hình cần đúng 39 cột như CIC-IoT2023 (thứ tự cột không quan trọng).`; d.raw = null; d.res = null; return; }
    let rows = pr.rows, cut = false; if (rows.length > 200000) { rows = rows.slice(0, 200000); cut = true; }
    if (!rows.length) { d.err = "File không có dòng dữ liệu nào."; return; }
    const X = C.toMatrix(rows, mc.featIdx), Z = C.standardize(X, DATA.scaler.mean, DATA.scaler.std);
    let truth = null, unk = 0;
    if (mc.labelIdx >= 0) {
      const g = [], y = []; rows.forEach(r => { const li = C.labelInfo(r[mc.labelIdx] || ""); g.push(li.g); y.push(li.y); if (li.y == null) unk++; });
      if (unk < rows.length) truth = { g, y, col: pr.header[mc.labelIdx], unk, hasGroups: g.some(v => G.includes(v)) };
    }
    d.raw = { X, Z, n: rows.length, name, truth, cut, header: pr.header, feat: mc.featIdx }; d.pg = 0; d.sel = null; d.filter = "all";
    scoreDetect();
  } catch (e) { d.err = "Không đọc được file: " + esc(e.message); d.raw = null; d.res = null; }
}
function scoreDetect() {
  const d = S.det; if (!d.raw) return;
  const mdl = getModel(d.agg, d.mal, d.seed); if (!mdl) { d.res = null; d.err = "Không có mô hình cho lựa chọn này."; return; }
  const sc = C.scoresOf(mdl.vec, d.raw.Z), thr = mdl.thr[d.fpr], n = sc.length, warn = new Uint8Array(n);
  let nw = 0; for (let i = 0; i < n; i++) if (sc[i] > thr) { warn[i] = 1; nw++; }
  const res = { sc, thr, warn, nw, n, mdl };
  const t = d.raw.truth;
  if (t) {
    let nb = 0, fb = 0, na = 0, da = 0; const per = {};
    for (let i = 0; i < n; i++) { const y = t.y[i]; if (y == null) continue;
      if (y === 0) { nb++; fb += warn[i]; } else { na++; da += warn[i]; const g = t.g[i]; if (g) { (per[g] = per[g] || { n: 0, det: 0 }); per[g].n++; per[g].det += warn[i]; } } }
    res.m = { nb, fb, na, da, per };
  }
  d.res = res; d.order = null;
}
function drawDetect() {
  const el = $("#dRes"); if (!el) return;
  const d = S.det, r = d.res;
  if (!r) { el.innerHTML = ""; return; }
  const t = d.raw.truth, m = r.m;
  let stats = `<div class="stats"><div class="stat"><b>${nf(r.n)}</b><span>bản ghi đã phân tích${d.raw.cut ? " (chỉ 200.000 dòng đầu)" : ""}</span></div>
   <div class="stat bad"><b>${nf(r.nw)}</b><span>cảnh báo Attack (${(100 * r.nw / r.n).toFixed(1)}%)</span></div>
   <div class="stat"><b>${nf(r.n - r.nw)}</b><span>bình thường</span></div>
   <div class="stat"><b>${r.thr.toFixed(2)}</b><span>ngưỡng cho FPR ${100 * d.fpr}%</span></div>`;
  if (m) stats += `<div class="stat"><b>${m.nb ? (100 * m.fb / m.nb).toFixed(2) + "%" : "-"}</b><span>FPR thực trên file (${nf(m.nb)} Benign)</span></div><div class="stat"><b>${m.na ? (100 * m.da / m.na).toFixed(1) + "%" : "-"}</b><span>Recall chung (${nf(m.na)} Attack)</span></div>`;
  stats += "</div>";
  // phân bố điểm
  const lo = Math.floor(Math.min(...r.sc.slice(0, 5e5)) - 0.1), hi = Math.ceil(Math.max(...r.sc.slice(0, 5e5)) + 0.1), nb = 36, edges = Array.from({ length: nb + 1 }, (_, i) => lo + (hi - lo) * i / nb);
  const series = t ? [{ name: "Benign", color: COL.clean, f: i => t.y[i] === 0 }, { name: "Attack", color: COL.fa, f: i => t.y[i] === 1 }, ...(t.unk ? [{ name: "Chưa rõ nhãn", color: "var(--ink-2)", f: i => t.y[i] == null }] : [])] : [{ name: "Bản ghi", color: COL.clean, f: () => true }];
  const bins = series.map(() => new Array(nb).fill(0));
  for (let i = 0; i < r.n; i++) { const b = Math.min(nb - 1, Math.max(0, Math.floor((r.sc[i] - lo) / (hi - lo) * nb))); series.forEach((s, k) => { if (s.f(i)) bins[k][b]++; }); }
  let grp = "";
  if (m && t.hasGroups) grp = `<div class="card"><header><h2>Recall theo nhóm tấn công trong file</h2><p>Mô hình chỉ phân loại Benign/Attack; tên nhóm lấy từ cột nhãn của file để thống kê.</p></header><div class="tw"><table><thead><tr><th>Nhóm</th><th>Số mẫu</th><th>Phát hiện</th><th>Bỏ sót</th><th>Recall</th></tr></thead><tbody>
    ${G.filter(g => m.per[g]).map(g => { const q = m.per[g]; return `<tr><td>${g}</td><td>${nf(q.n)}</td><td>${nf(q.det)}</td><td>${nf(q.n - q.det)}</td><td>${(100 * q.det / q.n).toFixed(1)}%</td></tr>`; }).join("")}</tbody></table></div></div>`;
  else if (m) grp = `<div class="note">File chỉ có nhãn Benign/Attack nên không tách được Recall theo 7 nhóm. Dùng cột nhãn có tên loại tấn công (ví dụ DDoS-SYN_Flood hoặc DDoS) để xem theo nhóm.</div>`;
  // bảng
  if (!d.order) { const idx = Array.from({ length: r.n }, (_, i) => i); d.order = idx; }
  let list = d.order;
  if (d.filter === "alert") list = list.filter(i => r.warn[i]);
  else if (d.filter === "ok") list = list.filter(i => !r.warn[i]);
  else if (d.filter === "wrong" && t) list = list.filter(i => t.y[i] != null && (t.y[i] === 1) !== !!r.warn[i]);
  if (d.sort === "score") list = [...list].sort((a, b) => r.sc[b] - r.sc[a]);
  const PS = 20, pages = Math.max(1, Math.ceil(list.length / PS)); d.pg = Math.min(d.pg, pages - 1);
  const slice = list.slice(d.pg * PS, d.pg * PS + PS);
  const lvl = i => { if (!r.warn[i]) return `<span class="muted">-</span>`; const mg = r.sc[i] - r.thr; return mg > 5 ? `<span class="badge bad">Cao</span>` : mg > 2 ? `<span class="badge warn">Trung bình</span>` : `<span class="badge warn">Thấp</span>`; };
  const rowsH = slice.map(i => { const y = t ? t.y[i] : null, ok = y == null ? null : (y === 1) === !!r.warn[i];
    return `<tr class="click ${d.sel === i ? "sel" : ""}" data-i="${i}" tabindex="0"><td>${i + 1}</td>${t ? `<td class="l">${esc(t.g[i] || (t.y[i] === 1 ? "Attack" : t.y[i] === 0 ? "Benign" : "?"))}</td>` : ""}<td>${r.sc[i].toFixed(2)}</td><td>${C.sigmoid(r.sc[i]).toFixed(3)}</td>
    <td class="l">${r.warn[i] ? `<span class="badge bad">▲ Cảnh báo</span>` : `<span class="badge ok">✓ Bình thường</span>`}</td><td class="l">${lvl(i)}</td>${t ? `<td class="l">${ok == null ? "-" : ok ? `<span class="pos">đúng</span>` : `<span class="neg">SAI</span>`}</td>` : ""}</tr>`; }).join("");
  let detail = "";
  if (d.sel != null) {
    const i = d.sel, z = []; for (let j = 0; j < 39; j++) z.push([C.FEATURES[j], d.raw.X[i * 39 + j], d.raw.Z[i * 39 + j]]);
    z.sort((a, b) => Math.abs(b[2]) - Math.abs(a[2]));
    detail = `<div class="card"><header><h2>Chi tiết bản ghi #${i + 1}</h2></header><div class="grid g2"><div>
      <dl class="kv"><dt>Kết luận</dt><dd>${r.warn[i] ? `<span class="badge bad">▲ Cảnh báo Attack</span>` : `<span class="badge ok">✓ Bình thường</span>`}</dd><dt>Điểm dự đoán</dt><dd>${r.sc[i].toFixed(3)} (ngưỡng ${r.thr.toFixed(3)})</dd><dt>Xác suất Attack</dt><dd>${(100 * C.sigmoid(r.sc[i])).toFixed(1)}%</dd><dt>Mức cảnh báo</dt><dd>${lvl(i)}</dd>${t ? `<dt>Nhãn trong file</dt><dd>${esc(t.g[i] || "-")}</dd>` : ""}</dl>
      ${r.warn[i] ? `<h3 style="margin-top:14px">Hướng xử lý đề xuất</h3><ol class="small" style="margin:4px 0 0;padding-left:18px"><li>Kiểm tra thiết bị phát sinh lưu lượng này.</li><li>Đối chiếu log mạng cùng thời điểm.</li><li>Nếu xác nhận tấn công, quản trị viên áp dụng biện pháp ngăn chặn.</li></ol><p class="small muted">Mô hình chưa xác định IP thủ phạm và không tự chặn kết nối.</p>` : ""}</div>
      <div><h3>Sáu đặc trưng lệch nhất so với lưu lượng huấn luyện</h3><table class="small"><thead><tr><th>Đặc trưng</th><th>Giá trị</th><th>Độ lệch (z)</th></tr></thead><tbody>${z.slice(0, 6).map(([n, v, zz]) => `<tr><td>${esc(n)}</td><td>${+v.toPrecision(5)}</td><td>${zz.toFixed(1)}</td></tr>`).join("")}</tbody></table></div></div></div>`;
  }
  el.innerHTML = `<p class="small muted" style="margin:0 0 10px">Tệp: <b>${esc(d.raw.name)}</b> · Mô hình: ${esc(AGG[d.agg])}, ${d.mal}% client độc hại, seed ${d.seed}${t && t.unk ? ` · ${nf(t.unk)} dòng có nhãn không nhận ra, bỏ qua khi tính Recall` : ""}</p>${stats}
  <div class="card"><header><h2>Phân bố điểm dự đoán</h2><p>Đường đỏ là ngưỡng; bên phải đường đỏ là cảnh báo.</p></header>${legend(series.map(s => ({ name: s.name, color: s.color })))}${histChart(bins, edges, series, r.thr)}</div>${grp}
  <div class="card"><header style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:end"><div><h2>Kết quả từng bản ghi</h2><p>Chọn một dòng để xem chi tiết. Mức cảnh báo theo độ vượt ngưỡng: Cao (hơn 5), Trung bình (2 đến 5), Thấp (dưới 2); đây là quy ước hiển thị.</p></div>
   <div class="controls" style="margin:0"><div class="field"><label for="dFilter">Hiển thị</label><select id="dFilter"><option value="all" ${d.filter === "all" ? "selected" : ""}>Tất cả</option><option value="alert" ${d.filter === "alert" ? "selected" : ""}>Chỉ cảnh báo</option><option value="ok" ${d.filter === "ok" ? "selected" : ""}>Chỉ bình thường</option>${t ? `<option value="wrong" ${d.filter === "wrong" ? "selected" : ""}>Chỉ dự đoán SAI</option>` : ""}</select></div>
   <div class="field"><label for="dSort">Sắp xếp</label><select id="dSort"><option value="file" ${d.sort === "file" ? "selected" : ""}>Thứ tự trong file</option><option value="score" ${d.sort === "score" ? "selected" : ""}>Điểm cao đến thấp</option></select></div>
   <button class="btn" id="dDl">Tải kết quả CSV</button></div></header>
   <div class="tw"><table><thead><tr><th>#</th>${t ? '<th class="l">Nhóm thật</th>' : ""}<th>Điểm</th><th>Xác suất Attack</th><th class="l">Kết luận</th><th class="l">Mức</th>${t ? '<th class="l">Đối chiếu</th>' : ""}</tr></thead><tbody>${rowsH || `<tr><td colspan="7" class="l muted">Không có bản ghi nào khớp bộ lọc.</td></tr>`}</tbody></table></div>
   <div class="pager"><span class="muted">${nf(list.length)} bản ghi · trang ${d.pg + 1}/${pages}</span><button class="btn" id="dPrev" ${d.pg ? "" : "disabled"}>Trước</button><button class="btn" id="dNext" ${d.pg < pages - 1 ? "" : "disabled"}>Sau</button></div></div>${detail}`;
  $("#dFilter").onchange = e => { d.filter = e.target.value; d.pg = 0; drawDetect(); };
  $("#dSort").onchange = e => { d.sort = e.target.value; d.pg = 0; drawDetect(); };
  $("#dPrev").onclick = () => { d.pg--; drawDetect(); }; $("#dNext").onclick = () => { d.pg++; drawDetect(); };
  el.querySelectorAll("tr.click").forEach(tr => { const f = () => { d.sel = +tr.dataset.i; drawDetect(); }; tr.onclick = f; tr.onkeydown = e => { if (e.key === "Enter") f(); }; });
  $("#dDl").onclick = () => {
    const out = ["stt,diem,xac_suat_attack,ket_luan" + (t ? ",nhom_that,doi_chieu" : "")];
    for (let i = 0; i < r.n; i++) out.push([i + 1, r.sc[i].toFixed(4), C.sigmoid(r.sc[i]).toFixed(4), r.warn[i] ? "CANH BAO" : "binh thuong"].concat(t ? [t.g[i] || "", t.y[i] == null ? "" : ((t.y[i] === 1) === !!r.warn[i] ? "dung" : "SAI")] : []).join(","));
    const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob(["﻿" + out.join("\n")], { type: "text/csv" })); a.download = "ket_qua_phat_hien.csv"; a.click();
  };
}
function bindDetect() {
  if (!hasModels()) return;
  const d = S.det, redo = () => { scoreDetect(); drawDetect(); };
  bindSeg("dAgg", v => { d.agg = v; refreshSeg("dAgg", v); redo(); });
  bindSeg("dMal", v => { d.mal = +v; refreshSeg("dMal", v); redo(); });
  bindSeg("dFpr", v => { d.fpr = v; refreshSeg("dFpr", v); redo(); });
  $("#dSeed").onchange = e => { d.seed = +e.target.value; redo(); };
  const drop = $("#drop"), inp = $("#dFile");
  const readFile = async f => { if (!f) return; drop.querySelector("b").textContent = "Đang đọc " + f.name + "..."; await new Promise(r => setTimeout(r, 30)); await loadCSVText(await f.text(), f.name); render(); };
  inp.onchange = () => readFile(inp.files[0]);
  ["dragover", "dragenter"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", e => readFile(e.dataTransfer.files[0]));
  $("#dSample").onclick = async () => { await loadCSVText(DATA.sample, "mẫu có sẵn (tập thi)"); render(); };
  drawDetect();
}
function refreshSeg(id, v) { document.querySelectorAll("#" + id + " button").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.v === String(v)))); }

/* ---------- trang 3: mô phỏng học liên kết ---------- */
const NR = META.rounds || 30, NC = META.clients || 10;
function stopSim() { const s = S.sim; s.playing = false; if (s.timer) { clearInterval(s.timer); s.timer = null; } }
function malIds(mal) { const k = Math.round(mal / 100 * NC); return new Set(C.shuffled(NC, C.rng(7 + mal)).slice(0, k)); }
function pageSim() {
  const s = S.sim;
  return `<h1>Mô phỏng học liên kết</h1><p class="lede">Quan sát từng vòng: máy chủ gửi mô hình, các client học trên dữ liệu riêng, gửi cập nhật về và máy chủ gộp lại. Đường loss lấy từ chính các lượt chạy thực nghiệm (trung bình 3 seed).</p>
  <div class="controls"><div class="field"><span class="lab">Bộ gộp</span>${seg("sAgg", [["FedAvg", "FedAvg"], ["TrimmedMean", "Trimmed Mean"]], s.agg)}</div>
  <div class="field"><span class="lab">Client độc hại</span>${seg("sMal", [[0, "0%"], [10, "10%"], [20, "20%"], [30, "30%"]], s.mal)}</div>
  <div class="field"><label for="sSpeed">Tốc độ</label><select id="sSpeed"><option value="0.5">Chậm</option><option value="1" selected>Vừa</option><option value="2.5">Nhanh</option></select></div></div>
  <div class="sim-wrap"><div class="card"><svg id="simSvg" class="chart" viewBox="0 0 560 410" role="img" aria-label="Sơ đồ máy chủ và 10 client"></svg><div class="status-line" id="simStatus" aria-live="polite"></div>
   <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap;align-items:center"><button class="btn primary" id="sPlay"></button><button class="btn" id="sStep">Bước tiếp</button><button class="btn" id="sReset">Về đầu</button><label class="small muted" style="margin-left:auto" for="sSlide">Vòng</label><input type="range" id="sSlide" min="0" max="${NR}" value="0" style="width:150px"></div></div>
   <div><div class="card"><header><h2>Loss trung bình của các client</h2></header><div id="simLoss"></div>
   <p class="small muted" style="margin:8px 0 0">Loss đo trên dữ liệu của từng client (kể cả nhãn đã bị đổi ở client độc hại), không phải trên tập thi sạch, nên loss cao hơn không tự có nghĩa mô hình tệ hơn.</p></div>
   <div class="card"><header><h2>Máy chủ gộp thế nào?</h2></header><div id="simAgg"></div></div></div></div>`;
}
function drawSim() {
  const s = S.sim, ids = malIds(s.mal), round = Math.floor(s.t / 4), phase = s.t % 4, fin = s.t >= NR * 4;
  const cx = 280, cy = 195, rx = 200, ry = 140, pos = Array.from({ length: NC }, (_, i) => { const a = -Math.PI / 2 + i * 2 * Math.PI / NC; return [cx + rx * Math.cos(a), cy + ry * Math.sin(a)]; });
  const motion = !matchMedia("(prefers-reduced-motion: reduce)").matches;
  let g = "";
  pos.forEach(([x, y], i) => { g += `<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="var(--line)" stroke-width="2"/>`; });
  const ph = fin ? -1 : phase;
  if (ph === 0 || ph === 2) pos.forEach(([x, y], i) => {
    const bad = ids.has(i), col = ph === 0 ? "var(--s1)" : (bad ? "var(--bad)" : "var(--s1)"), p = ph === 0 ? `M${cx},${cy} L${x},${y}` : `M${x},${y} L${cx},${cy}`;
    g += motion ? `<circle r="5" fill="${col}" stroke="var(--surface)" stroke-width="2"><animateMotion dur="${(0.9 / s.speed).toFixed(2)}s" repeatCount="indefinite" path="${p}"/></circle>` : `<circle cx="${(x + cx) / 2}" cy="${(y + cy) / 2}" r="5" fill="${col}"/>`;
  });
  pos.forEach(([x, y], i) => {
    const bad = ids.has(i), learning = ph === 1;
    g += `<g class="client-ring"><circle cx="${x}" cy="${y}" r="21" fill="var(--surface)" stroke="${bad ? "var(--bad)" : "var(--s1)"}" stroke-width="${bad ? 3 : 2}" ${learning && motion ? `style="animation:pulse ${(1 / s.speed).toFixed(2)}s ease-in-out infinite"` : ""}/><text x="${x}" y="${y + 4}" text-anchor="middle">C${i + 1}</text>`;
    if (bad) g += `<text x="${x}" y="${y + (y < cy ? -28 : 36)}" text-anchor="middle" style="fill:var(--bad);font-size:11px;font-weight:600">đổi nhãn</text>`;
    g += "</g>";
  });
  const agg = ph === 3;
  g += `<rect x="${cx - 52}" y="${cy - 28}" width="104" height="56" rx="10" fill="${agg ? "var(--s1)" : "var(--ink)"}"/><text x="${cx}" y="${cy - 4}" text-anchor="middle" style="fill:var(--surface);font-weight:650;font-size:13px">Máy chủ</text><text x="${cx}" y="${cy + 14}" text-anchor="middle" style="fill:var(--surface);font-size:11.5px">${s.agg === "FedAvg" ? "FedAvg" : "Trimmed Mean"}</text>`;
  $("#simSvg").innerHTML = `<style>@keyframes pulse{50%{stroke-width:5}}</style>` + g;
  const nm = Math.round(s.mal / 100 * NC), k = Math.round(Math.max(s.mal / 100, 0.1) * NC);
  const msgs = [`Máy chủ gửi mô hình toàn cục hiện tại cho cả ${NC} client.`, `Mỗi client học 1 epoch trên dữ liệu riêng.${nm ? ` ${nm} client độc hại đổi toàn bộ nhãn Attack thành Benign trước khi học.` : ""}`, `Các client gửi tham số mới về máy chủ.`, s.agg === "FedAvg" ? `Máy chủ lấy trung bình có trọng số theo số mẫu của ${NC} bản cập nhật.` : `Với từng tham số, máy chủ bỏ ${k} giá trị lớn nhất và ${k} nhỏ nhất rồi lấy trung bình ${NC - 2 * k} giá trị còn lại.`];
  const L = DATA.loss[rkey(s.agg, s.mal)], cur = L && round > 0 ? L.mean[round - 1] : null;
  $("#simStatus").innerHTML = fin ? `<b>Hoàn tất ${NR} vòng.</b> ${cur ? `Loss cuối: ${cur.toFixed(3)}.` : ""} Chuyển sang bộ gộp khác để so sánh.` : `<b>Vòng ${round + 1}/${NR}, bước ${phase + 1}/4.</b> ${msgs[phase]}${cur ? ` <span class="muted">Loss vòng trước: ${cur.toFixed(3)}.</span>` : ""}`;
  $("#sPlay").textContent = s.playing ? "Tạm dừng" : fin ? "Chạy lại" : "Chạy"; $("#sSlide").value = Math.min(round, NR);
  const ser = []; const fa = DATA.loss[rkey("FedAvg", s.mal)], tm = DATA.loss[rkey("TrimmedMean", s.mal)];
  if (fa) ser.push({ name: "FedAvg", color: s.mal === 0 ? COL.clean : COL.fa, vals: fa.mean, w: s.agg === "FedAvg" ? 3 : 1.6 });
  if (tm) ser.push({ name: "Trimmed Mean", color: COL.tm, vals: tm.mean, w: s.agg === "TrimmedMean" ? 3 : 1.6, dash: false });
  $("#simLoss").innerHTML = ser.length ? legend(ser.map(x => ({ name: x.name, color: x.color, line: 1 }))) + lineChart(ser, { upto: round, n: NR }) : `<p class="muted">Chưa có dữ liệu loss.</p>`;
  // minh họa gộp tham số
  const rand = C.rng(100 + s.mal), vals = []; for (let i = 0; i < NC; i++) vals.push([ids.has(i) ? 0.86 + 0.03 * C.gauss(rand) : 0.5 + 0.035 * C.gauss(rand), ids.has(i)]);
  vals.sort((a, b) => a[0] - b[0]); const kk = k, all = vals.reduce((a, v) => a + v[0], 0) / NC, kept = vals.slice(kk, NC - kk), tmv = kept.reduce((a, v) => a + v[0], 0) / kept.length;
  const X = v => 20 + (v - 0.3) / 0.7 * 520; let a = `<svg class="chart" viewBox="0 0 560 96" role="img" aria-label="Minh họa gộp một tham số">`;
  a += `<line class="axis" x1="20" x2="540" y1="46" y2="46"/>`;
  vals.forEach((v, i) => { const trimmed = s.agg === "TrimmedMean" && (i < kk || i >= NC - kk); a += `<circle cx="${X(v[0])}" cy="${46 + (i % 2 ? 9 : -9)}" r="6" fill="${trimmed ? "var(--surface)" : v[1] ? "var(--bad)" : "var(--s1)"}" stroke="${v[1] ? "var(--bad)" : "var(--s1)"}" stroke-width="2"/>`; });
  const mv = s.agg === "FedAvg" ? all : tmv;
  a += `<line x1="${X(mv)}" x2="${X(mv)}" y1="22" y2="72" stroke="var(--ink)" stroke-width="2.5"/><text x="${X(mv)}" y="86" text-anchor="middle" class="lbl">kết quả gộp ${mv.toFixed(2)}</text></svg>`;
  $("#simAgg").innerHTML = `<p class="small" style="margin:0 0 6px">Minh họa một tham số của mô hình (số liệu giả lập để dễ hình dung, không phải tham số thật). Chấm đỏ là client độc hại, vòng rỗng là giá trị bị cắt.</p>${a}
   <p class="small muted" style="margin:6px 0 0">${s.agg === "FedAvg" ? `Trung bình thường bị kéo lệch về phía client độc hại: ${all.toFixed(2)}.` : `Sau khi cắt ${kk} giá trị mỗi đầu còn ${tmv.toFixed(2)}, gần giá trị của các client trung thực hơn trung bình thường (${all.toFixed(2)}).`} Tỉ lệ cắt bằng tỉ lệ client độc hại, tối thiểu 10%.</p>`;
}
function simStep(n) {
  const s = S.sim; s.t = Math.min(NR * 4, s.t + (n || 1)); drawSim();
  if (s.t >= NR * 4) stopSim(), drawSim();
}
function bindSim() {
  const s = S.sim;
  const restartTimer = () => { if (s.timer) clearInterval(s.timer); s.timer = null; if (s.playing) s.timer = setInterval(() => simStep(1), 1000 / s.speed); };
  bindSeg("sAgg", v => { s.agg = v; refreshSeg("sAgg", v); drawSim(); });
  bindSeg("sMal", v => { s.mal = +v; refreshSeg("sMal", v); drawSim(); });
  $("#sSpeed").onchange = e => { s.speed = +e.target.value; restartTimer(); drawSim(); };
  $("#sPlay").onclick = () => { if (s.t >= NR * 4) s.t = 0; s.playing = !s.playing; restartTimer(); drawSim(); };
  $("#sStep").onclick = () => { stopSim(); simStep(1); };
  $("#sReset").onclick = () => { stopSim(); s.t = 0; drawSim(); };
  $("#sSlide").oninput = e => { stopSim(); s.t = +e.target.value * 4; drawSim(); };
  drawSim();
}

/* ---------- trang 5: dữ liệu mới và học thêm ---------- */
function pageLearn() {
  const l = S.learn;
  if (!hasModels()) return `<h1>Dữ liệu mới và học thêm</h1><p class="lede">Nạp CSV có nhãn, để các client học thêm rồi so sánh mô hình trước và sau.</p>${noModelNote()}`;
  const ds = l.ds;
  const bs = { agg: l.baseAgg, mal: l.baseMal, seed: l.baseSeed, fpr: l.fpr };
  return `<h1>Dữ liệu mới và học thêm</h1><p class="lede">Khác với trang Phát hiện (chỉ dự đoán), trang này cho mô hình học thêm: dữ liệu mới có nhãn được chia cho các client, huấn luyện liên kết thêm vài vòng, rồi so sánh trước/sau trên phần dữ liệu được giữ riêng để thi.</p>
  <div class="card"><header><h2>1. Chọn mô hình gốc</h2></header><div class="controls" style="margin:0">${modelPicker("l", { agg: l.baseAgg, mal: l.baseMal, seed: l.baseSeed, fpr: l.fpr })}</div></div>
  <div class="card"><header><h2>2. Nạp CSV có nhãn</h2><p>Cần đủ 39 cột đặc trưng và một cột nhãn (label, group hoặc type): Benign/Attack, 0/1, hoặc tên loại tấn công. Có thể dùng <a href="sample_traffic.csv" download>sample_traffic.csv</a>, gồm các dòng của tập thi mà mô hình chưa từng học.</p></header>
   <label class="drop" id="lDrop"><input type="file" id="lFile" accept=".csv,text/csv"><b>Chọn file CSV hoặc kéo thả vào đây</b></label>
   <div style="margin-top:10px"><button class="btn" id="lSample" ${DATA.sample ? "" : "disabled"}>Dùng CSV mẫu có sẵn</button></div>
   ${l.err ? `<div class="note bad" style="margin:12px 0 0">${l.err}</div>` : ""}
   ${ds ? `<p class="small" style="margin:12px 0 0"><b>${esc(ds.name)}</b>: ${nf(ds.n)} dòng, ${nf(ds.nb)} Benign và ${nf(ds.na)} Attack${ds.unk ? `, ${nf(ds.unk)} dòng nhãn không nhận ra (bỏ qua)` : ""}.</p>` : ""}</div>
  <div class="card"><header><h2>3. Cấu hình học thêm</h2><p>Tách sẵn 30% dữ liệu để thi và chọn ngưỡng; 70% còn lại chia ngẫu nhiên cho các client để học. Phần thi không bao giờ được dùng để học.</p></header>
   <div class="controls"><div class="field"><span class="lab">Bộ gộp</span>${seg("lLAgg", [["FedAvg", "FedAvg"], ["TrimmedMean", "Trimmed Mean"]], l.agg)}</div>
   <div class="field"><label for="lCl">Số client</label><input type="number" id="lCl" min="2" max="10" value="${l.clients}" style="width:80px"></div>
   <div class="field"><label for="lMalN">Client độc hại (đổi nhãn)</label><input type="number" id="lMalN" min="0" max="5" value="${l.malicious}" style="width:80px"></div>
   <div class="field"><label for="lRounds">Số vòng</label><input type="number" id="lRounds" min="1" max="20" value="${l.rounds}" style="width:80px"></div></div>
   <button class="btn primary" id="lRun" ${ds && !l.running ? "" : "disabled"}>Học thêm</button> <button class="btn" id="lCancel" ${l.running ? "" : "disabled"}>Dừng</button>
   <div id="lProg" style="margin-top:12px"></div></div>
  <div id="lOut"></div>`;
}
async function loadLearnCSV(text, name) {
  const l = S.learn; l.err = ""; l.ds = null; l.out = null;
  try {
    const pr = C.parseCSV(text), mc = C.mapColumns(pr.header);
    if (mc.missing.length) { l.err = `<b>File thiếu ${mc.missing.length} cột đặc trưng:</b> ${esc(mc.missing.slice(0, 8).join(", "))}.`; return; }
    if (mc.labelIdx < 0) { l.err = "<b>Không thấy cột nhãn.</b> Thêm cột <code>label</code> hoặc <code>group</code> (Benign/Attack hoặc tên loại tấn công) để có thể học."; return; }
    const keep = [], y = [], g = []; let unk = 0;
    pr.rows.forEach((r, i) => { const li = C.labelInfo(r[mc.labelIdx] || ""); if (li.y == null) unk++; else { keep.push(r); y.push(li.y); g.push(li.g); } });
    const nb = y.filter(v => v === 0).length, na = y.length - nb;
    if (nb < 40 || na < 40) { l.err = `<b>Cần ít nhất 40 dòng Benign và 40 dòng Attack</b> (file có ${nb} Benign, ${na} Attack) để vừa học vừa giữ lại phần thi.`; return; }
    const X = C.toMatrix(keep, mc.featIdx);
    l.ds = { name, n: y.length, nb, na, unk, Z: C.standardize(X, DATA.scaler.mean, DATA.scaler.std), y, g };
  } catch (e) { l.err = "Không đọc được file: " + esc(e.message); }
}
function strat(ds, rand) {
  const b = [], a = []; ds.y.forEach((v, i) => (v ? a : b).push(i));
  const sh = arr => C.shuffled(arr.length, rand).map(k => arr[k]);
  const B = sh(b), A = sh(a), hb = Math.max(2, Math.round(B.length * .3)), ha = Math.max(1, Math.round(A.length * .3));
  const hbB = B.slice(0, hb), cal = hbB.slice(0, Math.floor(hb / 2)), tb = hbB.slice(Math.floor(hb / 2));
  return { cal, test: tb.concat(A.slice(0, ha)), train: B.slice(hb).concat(A.slice(ha)) };
}
function subZ(ds, idx) { const Z = new Float64Array(idx.length * 39); idx.forEach((i, k) => Z.set(ds.Z.subarray(i * 39, i * 39 + 39), k * 39)); return Z; }
async function runLearn() {
  const l = S.learn, ds = l.ds, mdl = getModel(l.baseAgg, l.baseMal, l.baseSeed);
  l.running = true; l.cancel = false; l.out = null; render(true);
  const rand = C.rng(2026), sp = strat(ds, rand);
  let tr = sp.train; if (tr.length > 30000) tr = C.shuffled(tr.length, rand).slice(0, 30000).map(k => sp.train[k]);
  const trainSet = { Z: subZ(ds, tr), y: tr.map(i => ds.y[i]) };
  const calZ = subZ(ds, sp.cal), testZ = subZ(ds, sp.test), meta = { g: sp.test.map(i => ds.g[i]), y: sp.test.map(i => ds.y[i]) };
  const base = Float64Array.from(mdl.vec), fprs = ["0.01", "0.05"];
  const before = C.scoresOf(base, testZ), beforeCal = C.scoresOf(base, calZ);
  const mal = Math.min(l.malicious, Math.floor(l.clients / 2));
  const t0 = performance.now();
  let res;
  try {
    res = await C.federatedLearn(trainSet, { agg: l.agg, rounds: l.rounds, clients: l.clients, malicious: mal, epochs: 1, lr: 1e-3, bs: 128, seed: 7, base }, p => {
      if (l.cancel) throw new Error("cancel");
      const el = $("#lProg"); if (el) el.innerHTML = `<progress max="${p.rounds * p.clients}" value="${(p.round - 1) * p.clients + p.client}"></progress><span class="small muted">Vòng ${p.round}/${p.rounds}, client ${p.client}/${p.clients}${p.losses.length ? ` · loss vòng trước ${p.losses[p.losses.length - 1].toFixed(3)}` : ""}</span>`;
    });
  } catch (e) { l.running = false; l.err = e.message === "cancel" ? "" : "Lỗi khi học: " + esc(e.message); l.out = null; render(true); return; }
  const after = C.scoresOf(res.vec, testZ), afterCal = C.scoresOf(res.vec, calZ);
  l.out = { fpr: l.fpr, b: C.evalAtFpr(beforeCal, before, meta, +l.fpr), a: C.evalAtFpr(afterCal, after, meta, +l.fpr), losses: res.losses, malN: mal, nTrain: tr.length, nTest: sp.test.length, nCal: sp.cal.length, sec: (performance.now() - t0) / 1000, cfg: { agg: l.agg, clients: l.clients, rounds: l.rounds } };
  l.running = false; render(true);
}
function drawLearnOut() {
  const o = S.learn.out, el = $("#lOut"); if (!el || !o) return;
  const dv = (x, y) => { const d = (y - x) * 100; return `<span class="${d > 0.05 ? "pos" : d < -0.05 ? "neg" : ""}">${d >= 0 ? "+" : ""}${d.toFixed(1)}</span>`; };
  const gs = G.filter(g => o.b.per[g] || o.a.per[g]);
  el.innerHTML = `<div class="card"><header><h2>4. Kết quả trước và sau khi học thêm</h2><p>Cùng tập thi (${nf(o.nTest)} mẫu) và ngưỡng chọn lại trên ${nf(o.nCal)} mẫu Benign riêng để FPR bằng nhau (mục tiêu ${100 * o.fpr}%). Học trên ${nf(o.nTrain)} mẫu, ${o.cfg.rounds} vòng, ${o.cfg.clients} client${o.malN ? `, ${o.malN} client độc hại` : ""}, trong ${o.sec.toFixed(1)} giây.</p></header>
  <div class="stats"><div class="stat"><b>${(100 * o.b.recall).toFixed(1)}% → ${(100 * o.a.recall).toFixed(1)}%</b><span>Recall chung (${dv(o.b.recall, o.a.recall)} điểm %)</span></div>
  <div class="stat"><b>${(100 * o.b.fprReal).toFixed(2)}% → ${(100 * o.a.fprReal).toFixed(2)}%</b><span>FPR thực trên tập thi</span></div>
  <div class="stat"><b>${nf(o.b.nAttack - o.b.detected)} → ${nf(o.a.nAttack - o.a.detected)}</b><span>Attack bị bỏ sót</span></div></div>
  ${gs.length ? `<div class="tw"><table><thead><tr><th>Nhóm</th><th>Số mẫu</th><th>Recall trước</th><th>Recall sau</th><th>Chênh lệch (điểm %)</th><th>Bỏ sót trước → sau</th></tr></thead><tbody>${gs.map(g => { const b = o.b.per[g] || { n: 0, det: 0 }, a = o.a.per[g] || { n: 0, det: 0 }; return `<tr><td>${g}</td><td>${nf(b.n)}</td><td>${(100 * b.det / b.n).toFixed(1)}%</td><td>${(100 * a.det / a.n).toFixed(1)}%</td><td>${dv(b.det / b.n, a.det / a.n)}</td><td>${nf(b.n - b.det)} → ${nf(a.n - a.det)}</td></tr>`; }).join("")}</tbody></table></div>` : `<p class="small muted">File chỉ có nhãn Benign/Attack nên không tách theo nhóm.</p>`}
  <div style="margin-top:14px"><h3>Loss theo vòng khi học thêm</h3>${lineChart([{ name: "Loss", color: COL.tm, vals: o.losses }], { n: Math.max(o.losses.length, 2), h: 200 })}</div>
  <p class="small muted" style="margin:10px 0 0">${o.nCal < 100 ? `<b>Lưu ý:</b> chỉ có ${o.nCal} mẫu Benign để chọn ngưỡng nên FPR thực lệch nhiều so với mục tiêu; hãy dùng file lớn hơn để kết quả đáng tin. ` : ""}Kết quả chỉ nói về dữ liệu trong file bạn nạp. Tập thi nhỏ thì số liệu dao động nhiều; hãy xem số mẫu từng nhóm trước khi kết luận mô hình "thông minh hơn". Mô hình mới nằm trong bộ nhớ trình duyệt và không ghi đè 24 mô hình gốc.</p></div>`;
}
function bindLearn() {
  if (!hasModels()) return; const l = S.learn;
  bindSeg("lAgg", v => { l.baseAgg = v; refreshSeg("lAgg", v); }); bindSeg("lMal", v => { l.baseMal = +v; refreshSeg("lMal", v); });
  bindSeg("lFpr", v => { l.fpr = v; refreshSeg("lFpr", v); }); $("#lSeed").onchange = e => { l.baseSeed = +e.target.value; };
  bindSeg("lLAgg", v => { l.agg = v; refreshSeg("lLAgg", v); });
  $("#lCl").onchange = e => { l.clients = Math.max(2, Math.min(10, +e.target.value || 10)); e.target.value = l.clients; };
  $("#lMalN").onchange = e => { l.malicious = Math.max(0, Math.min(5, +e.target.value || 0)); e.target.value = l.malicious; };
  $("#lRounds").onchange = e => { l.rounds = Math.max(1, Math.min(20, +e.target.value || 5)); e.target.value = l.rounds; };
  const drop = $("#lDrop"), inp = $("#lFile");
  const rd = async f => { if (!f) return; drop.querySelector("b").textContent = "Đang đọc " + f.name + "..."; await new Promise(r => setTimeout(r, 30)); await loadLearnCSV(await f.text(), f.name); render(); };
  inp.onchange = () => rd(inp.files[0]);
  ["dragover", "dragenter"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", e => rd(e.dataTransfer.files[0]));
  $("#lSample").onclick = async () => { await loadLearnCSV(DATA.sample, "mẫu có sẵn (tập thi)"); render(); };
  $("#lRun").onclick = runLearn; $("#lCancel").onclick = () => { l.cancel = true; };
  drawLearnOut();
}

/* ---------- điều phối ---------- */
function render(keep) {
  drawNav();
  const v = $("#view"), p = S.page;
  v.innerHTML = p === "overview" ? pageOverview() : p === "detect" ? pageDetect() : p === "sim" ? pageSim() : p === "compare" ? pageCompare() : pageLearn();
  if (p === "compare") bindCompare(); else if (p === "detect") bindDetect(); else if (p === "sim") bindSim(); else if (p === "learn") bindLearn();
}
const h = (location.hash || "").slice(1); if (PAGES.some(x => x[0] === h)) S.page = h;
render();
window.FLIDS_APP = { S, go, render };
})();
