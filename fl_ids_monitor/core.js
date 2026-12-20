/* core.js - đọc CSV và chạy mô hình MLP 39-64-32-1 trong trình duyệt. */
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

  const api = { GROUPS, FEATURES, D, parseCSV, mapColumns, labelInfo, groupOfName, toMatrix, standardize, b64ToF32, scoresOf, sigmoid };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.FLIDS = api;
})(typeof window !== "undefined" ? window : globalThis);