/* core.js - phần tính toán thuần (không đụng giao diện): đọc CSV, mô hình MLP 39-64-32-1,
   suy luận, chọn ngưỡng theo FPR, huấn luyện liên kết (FedAvg / Trimmed Mean) ngay trong trình duyệt. */
(function (root) {
  "use strict";
  const GROUPS = ["DDoS", "DoS", "Mirai", "Recon", "Web-based", "BruteForce", "Spoofing"];
  const FEATURES = ["Header_Length", "Protocol Type", "Time_To_Live", "Rate", "fin_flag_number", "syn_flag_number",
    "rst_flag_number", "psh_flag_number", "ack_flag_number", "ece_flag_number", "cwr_flag_number", "ack_count",
    "syn_count", "fin_count", "rst_count", "HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "TCP", "UDP",
    "DHCP", "ARP", "ICMP", "IGMP", "IPv", "LLC", "Tot sum", "Min", "Max", "AVG", "Std", "Tot size", "IAT",
    "Number", "Variance"];
  const D = 39, H1 = 64, H2 = 32;
  const NPARAM = H1 * D + H1 + H2 * H1 + H2 + H2 + 1; // 4673, cùng thứ tự tham số với PyTorch

  const norm = s => String(s).toLowerCase().replace(/[^a-z0-9]/g, "");

  /* ---------- CSV ---------- */
  function parseCSV(text) {
    if (text.charCodeAt(0) === 0xFEFF) text = text.slice(1);
    let rows = [];
    if (text.indexOf('"') < 0) {
      const lines = text.split(/\r?\n/);
      for (const ln of lines) if (ln.length) rows.push(ln.split(","));
    } else {
      let row = [], cur = "", q = false;
      for (let i = 0; i < text.length; i++) {
        const c = text[i];
        if (q) { if (c === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
        else if (c === '"') q = true;
        else if (c === ",") { row.push(cur); cur = ""; }
        else if (c === "\n") { row.push(cur); rows.push(row); row = []; cur = ""; }
        else if (c !== "\r") cur += c;
      }
      if (cur.length || row.length) { row.push(cur); rows.push(row); }
    }
    const header = (rows.shift() || []).map(s => s.trim());
    return { header, rows };
  }

  const LABEL_NAMES = ["label", "group", "type", "nhom", "class", "labels", "attack", "nhan"];
  function mapColumns(header) {
    const h = header.map(norm);
    const featIdx = FEATURES.map(f => h.indexOf(norm(f)));
    const missing = FEATURES.filter((f, i) => featIdx[i] < 0);
    let labelIdx = -1;
    for (const nm of LABEL_NAMES) { const k = h.indexOf(nm); if (k >= 0) { labelIdx = k; break; } }
    return { featIdx, missing, labelIdx };
  }

  function groupOfName(name) {
    const l = String(name).trim().toLowerCase();
    if (!l) return null;
    for (const g of GROUPS) if (norm(g) === norm(l)) return g;
    if (l.startsWith("ddos-")) return "DDoS";
    if (l.startsWith("dos-")) return "DoS";
    if (l.startsWith("mirai-")) return "Mirai";
    if (l.startsWith("recon-") || l === "vulnerabilityscan") return "Recon";
    if (["sqlinjection", "commandinjection", "xss", "uploading_attack", "browserhijacking", "backdoor_malware"].includes(l)) return "Web-based";
    if (l === "dictionarybruteforce") return "BruteForce";
    if (l === "mitm-arpspoofing" || l === "dns_spoofing") return "Spoofing";
    return null;
  }
  /* trả {g: nhóm hoặc null, y: 0 (Benign) / 1 (Attack) / null (không hiểu)} */
  function labelInfo(v) {
    const l = String(v).trim().toLowerCase();
    if (l.startsWith("benign") || l === "0" || l === "normal" || l === "binh thuong" || l === "bình thường") return { g: "Benign", y: 0 };
    if (l === "attack" || l === "1" || l === "tan cong" || l === "tấn công") return { g: null, y: 1 };
    const g = groupOfName(l);
    if (g) return { g, y: 1 };
    return { g: null, y: null };
  }

  /* chuyển các dòng CSV thành ma trận số (n x 39); inf / NaN / rỗng -> 0 như lúc tiền xử lý */
  function toMatrix(rows, featIdx) {
    const n = rows.length, X = new Float64Array(n * D);
    for (let i = 0; i < n; i++) {
      const r = rows[i];
      for (let j = 0; j < D; j++) {
        const v = parseFloat(r[featIdx[j]]);
        X[i * D + j] = Number.isFinite(v) ? v : 0;
      }
    }
    return X;
  }
  function standardize(X, mean, std) {
    const n = X.length / D, Z = new Float64Array(X.length);
    for (let i = 0; i < n; i++) for (let j = 0; j < D; j++) Z[i * D + j] = (X[i * D + j] - mean[j]) / (std[j] || 1);
    return Z;
  }

  /* ---------- mô hình ---------- */
  function b64ToF32(b64) {
    const bin = typeof atob === "function" ? atob(b64) : Buffer.from(b64, "base64").toString("binary");
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return new Float32Array(u8.buffer);
  }
  function layout() {
    let o = 0; const L = {};
    L.W1 = o; o += H1 * D; L.b1 = o; o += H1;
    L.W2 = o; o += H2 * H1; L.b2 = o; o += H2;
    L.W3 = o; o += H2; L.b3 = o; o += 1;
    return L;
  }
  const L = layout();

  function scoresOf(vec, Z) {
    const n = Z.length / D, out = new Float64Array(n), h1 = new Float64Array(H1), h2 = new Float64Array(H2);
    for (let i = 0; i < n; i++) {
      const xo = i * D;
      for (let a = 0; a < H1; a++) {
        let s = vec[L.b1 + a]; const wo = L.W1 + a * D;
        for (let j = 0; j < D; j++) s += vec[wo + j] * Z[xo + j];
        h1[a] = s > 0 ? s : 0;
      }
      for (let b = 0; b < H2; b++) {
        let s = vec[L.b2 + b]; const wo = L.W2 + b * H1;
        for (let a = 0; a < H1; a++) s += vec[wo + a] * h1[a];
        h2[b] = s > 0 ? s : 0;
      }
      let o = vec[L.b3];
      for (let b = 0; b < H2; b++) o += vec[L.W3 + b] * h2[b];
      out[i] = o;
    }
    return out;
  }
  const sigmoid = z => 1 / (1 + Math.exp(-z));

  function quantile(arr, q) { // giống numpy.quantile (nội suy tuyến tính)
    const s = Float64Array.from(arr).sort();
    const pos = (s.length - 1) * q, lo = Math.floor(pos), hi = Math.ceil(pos);
    return s[lo] + (s[hi] - s[lo]) * (pos - lo);
  }

  /* ---------- ngẫu nhiên có seed ---------- */
  function rng(seed) {
    let a = seed >>> 0;
    return function () {
      a = (a + 0x6D2B79F5) >>> 0; let t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function shuffled(n, rand) {
    const a = Array.from({ length: n }, (_, i) => i);
    for (let i = n - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
    return a;
  }
  function gauss(rand) { return Math.sqrt(-2 * Math.log(rand() + 1e-12)) * Math.cos(2 * Math.PI * rand()); }

  /* ---------- huấn luyện cục bộ (Adam, BCE, như local_train trong fl_core.py) ---------- */
  function trainLocal(vec0, Z, y, opt, rand) {
    const { epochs, lr, bs } = opt;
    const n = y.length, p = Float64Array.from(vec0), g = new Float64Array(NPARAM);
    const m = new Float64Array(NPARAM), v = new Float64Array(NPARAM);
    const b1 = 0.9, b2 = 0.999, eps = 1e-8; let step = 0, tot = 0, cnt = 0;
    const h1 = new Float64Array(H1), h2 = new Float64Array(H2), d1 = new Float64Array(H1), d2 = new Float64Array(H2);
    for (let ep = 0; ep < epochs; ep++) {
      const perm = shuffled(n, rand);
      for (let s = 0; s < n; s += bs) {
        const B = Math.min(bs, n - s); g.fill(0);
        for (let k = 0; k < B; k++) {
          const i = perm[s + k], xo = i * D;
          for (let a = 0; a < H1; a++) {
            let z = p[L.b1 + a]; const wo = L.W1 + a * D;
            for (let j = 0; j < D; j++) z += p[wo + j] * Z[xo + j];
            h1[a] = z > 0 ? z : 0;
          }
          for (let b = 0; b < H2; b++) {
            let z = p[L.b2 + b]; const wo = L.W2 + b * H1;
            for (let a = 0; a < H1; a++) z += p[wo + a] * h1[a];
            h2[b] = z > 0 ? z : 0;
          }
          let o = p[L.b3];
          for (let b = 0; b < H2; b++) o += p[L.W3 + b] * h2[b];
          const yi = y[i];
          tot += Math.max(o, 0) - o * yi + Math.log1p(Math.exp(-Math.abs(o))); cnt++;
          const dout = (sigmoid(o) - yi) / B;
          g[L.b3] += dout;
          for (let b = 0; b < H2; b++) {
            g[L.W3 + b] += dout * h2[b];
            d2[b] = h2[b] > 0 ? dout * p[L.W3 + b] : 0;
          }
          d1.fill(0);
          for (let b = 0; b < H2; b++) {
            const db = d2[b]; if (db === 0) continue;
            g[L.b2 + b] += db; const wo = L.W2 + b * H1;
            for (let a = 0; a < H1; a++) { g[wo + a] += db * h1[a]; d1[a] += db * p[wo + a]; }
          }
          for (let a = 0; a < H1; a++) {
            if (h1[a] <= 0 || d1[a] === 0) continue;
            const da = d1[a]; g[L.b1 + a] += da; const wo = L.W1 + a * D;
            for (let j = 0; j < D; j++) g[wo + j] += da * Z[xo + j];
          }
        }
        step++;
        const c1 = 1 - Math.pow(b1, step), c2 = 1 - Math.pow(b2, step);
        for (let q = 0; q < NPARAM; q++) {
          m[q] = b1 * m[q] + (1 - b1) * g[q]; v[q] = b2 * v[q] + (1 - b2) * g[q] * g[q];
          p[q] -= lr * (m[q] / c1) / (Math.sqrt(v[q] / c2) + eps);
        }
      }
    }
    return { vec: p, loss: tot / Math.max(cnt, 1) };
  }

  /* ---------- gộp tham số ---------- */
  function fedavg(ups, sizes) {
    const tot = sizes.reduce((a, b) => a + b, 0), out = new Float64Array(NPARAM);
    ups.forEach((u, c) => { const w = sizes[c] / tot; for (let q = 0; q < NPARAM; q++) out[q] += w * u[q]; });
    return out;
  }
  function trimmedMean(ups, trim) {
    const C = ups.length, k = Math.round(trim * C), out = new Float64Array(NPARAM), col = new Float64Array(C);
    for (let q = 0; q < NPARAM; q++) {
      for (let c = 0; c < C; c++) col[c] = ups[c][q];
      col.sort(); let s = 0;
      for (let c = k; c < C - k; c++) s += col[c];
      out[q] = s / (C - 2 * k);
    }
    return out;
  }

  /* ---------- đánh giá ở FPR cố định ---------- */
  /* calScores: điểm của tập Benign riêng để chọn ngưỡng; meta: {g:[nhóm], y:[0/1]} của tập thi */
  function evalAtFpr(calScores, testScores, meta, fpr) {
    const thr = quantile(calScores, 1 - fpr), per = {};
    let nb = 0, fb = 0, na = 0, da = 0;
    for (let i = 0; i < testScores.length; i++) {
      const w = testScores[i] > thr, y = meta.y[i], g = meta.g[i];
      if (y === 0) { nb++; if (w) fb++; }
      else { na++; if (w) da++; if (g) { (per[g] = per[g] || { n: 0, det: 0 }); per[g].n++; if (w) per[g].det++; } }
    }
    return { thr, fprReal: nb ? fb / nb : NaN, recall: na ? da / na : NaN, nAttack: na, nBenign: nb, detected: da, per };
  }

  /* ---------- học liên kết trong trình duyệt ---------- */
  const tick = () => new Promise(r => setTimeout(r, 0));
  /* data: {Z (đã chuẩn hóa), y (0/1)} dành cho huấn luyện; opts: {agg, rounds, clients, malicious, epochs, lr, bs, seed, base} */
  async function federatedLearn(train, opts, onProgress) {
    const rand = rng(opts.seed || 1);
    const n = train.y.length, C = opts.clients, order = shuffled(n, rand);
    const clientIdx = Array.from({ length: C }, () => []);
    order.forEach((i, k) => clientIdx[k % C].push(i));
    const malSet = new Set(shuffled(C, rand).slice(0, opts.malicious));
    const clients = clientIdx.map((idx, c) => {
      const Z = new Float64Array(idx.length * D), y = new Float64Array(idx.length);
      idx.forEach((i, k) => { Z.set(train.Z.subarray(i * D, i * D + D), k * D); y[k] = train.y[i]; });
      if (malSet.has(c)) for (let k = 0; k < y.length; k++) if (y[k] === 1) y[k] = 0; // Label Flipping 100%
      return { Z, y };
    });
    let gvec = Float64Array.from(opts.base);
    const losses = [], sizes = clients.map(c => c.y.length);
    const trim = Math.max(opts.malicious / C, 0.1);
    for (let r = 0; r < opts.rounds; r++) {
      const ups = [], ls = [];
      for (let c = 0; c < C; c++) {
        const res = trainLocal(gvec, clients[c].Z, clients[c].y, opts, rand);
        ups.push(res.vec); ls.push(res.loss);
        if (onProgress) onProgress({ round: r + 1, rounds: opts.rounds, client: c + 1, clients: C, losses });
        await tick();
      }
      gvec = opts.agg === "FedAvg" ? fedavg(ups, sizes) : trimmedMean(ups, trim);
      losses.push(ls.reduce((a, b) => a + b, 0) / ls.length);
      if (onProgress) onProgress({ round: r + 1, rounds: opts.rounds, client: C, clients: C, losses, done: r + 1 === opts.rounds });
    }
    return { vec: gvec, losses, malicious: [...malSet].sort((a, b) => a - b), sizes };
  }

  const api = { GROUPS, FEATURES, D, NPARAM, parseCSV, mapColumns, labelInfo, groupOfName, toMatrix, standardize,
    b64ToF32, scoresOf, sigmoid, quantile, rng, shuffled, gauss, trainLocal, fedavg, trimmedMean, evalAtFpr,
    federatedLearn };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.FLIDS = api;
})(typeof window !== "undefined" ? window : globalThis);
