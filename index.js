// ============================================================================
// supabase-guard — 用 anon key 掃 Supabase 資料庫敏感外洩(RLS/欄位授權漏鎖)
//                  + pre-push hook 紅燈擋部署。
// ----------------------------------------------------------------------------
// 為什麼需要：前端直連 Supabase(anon key 公開在 bundle 裡)時，每張表的安全
// 100% 靠 RLS/授權設定。漏鎖一張表、或改壞一條 policy，敏感資料就靜靜外洩，
// 畫面完全正常、沒有報錯。這個 kit 把「哪些表/欄位絕對不能被 anon 讀到」寫成
// 可執行契約，用真的 anon key 去打 REST API 驗證，任何一條破功就紅燈。
//
// 零依賴（node 18+ 內建 fetch）。secret 一律注入，kit 內不 fallback 公開值。
// ============================================================================

/**
 * @param {object} opts
 * @param {string} opts.url        Supabase URL（必填，注入）
 * @param {string} opts.anonKey    anon/publishable key（必填，注入）— 模擬未登入攻擊者
 * @param {string} [opts.serviceKey] service_role key（選填）— 只用於「列出全表、偵測新表未申報」
 * @param {object} opts.contract   資安契約：
 * @param {string[]} [opts.contract.mustBeEmpty]   這些表 anon 一列都不能讀到（PII/金流/名單/內部）
 * @param {Array<[string,string]>} [opts.contract.forbiddenColumns]  [表,欄位] anon 不能 select 到有值的該欄（付費影片/下載/全文/內部備註）
 * @param {Array<[string,string,string?]>} [opts.contract.forbiddenRows] [表,PostgREST過濾,說明] anon 不能讀到符合條件的列（如未審評論）
 * @param {string[]} [opts.contract.knownPublic]   已知「公開沒關係」的表（偵測新表未申報時排除）
 * @param {number} [opts.timeoutMs]  單一請求逾時（預設 15000）
 * @param {typeof fetch} [opts.fetch] 注入 fetch（測試用；預設用 global fetch）
 */
function createGuard(opts = {}) {
  const { url, anonKey, serviceKey, contract = {}, timeoutMs = 15000 } = opts;
  const _fetch = opts.fetch || globalThis.fetch;
  if (!url || !anonKey) {
    throw new Error("supabase-guard: 必須注入 { url, anonKey }（別 fallback 公開值）");
  }
  if (typeof _fetch !== "function") {
    throw new Error("supabase-guard: 環境缺少 fetch（需 node 18+ 或注入 opts.fetch）");
  }
  const base = url.replace(/\/$/, "");
  const {
    mustBeEmpty = [],
    forbiddenColumns = [],
    forbiddenRows = [],
    knownPublic = [],
  } = contract;

  const anonHeaders = { apikey: anonKey, Authorization: `Bearer ${anonKey}` };

  async function req(path, headers) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await _fetch(`${base}/rest/v1/${path}`, { headers, signal: ctrl.signal });
      let body = null;
      try { body = await res.json(); } catch { body = null; }
      return { status: res.status, ok: res.ok, body };
    } finally {
      clearTimeout(timer);
    }
  }

  async function anonRows(path) {
    const r = await req(path, anonHeaders);
    if (!r.ok) return { blocked: true, rows: [] };
    return { blocked: false, rows: Array.isArray(r.body) ? r.body : [] };
  }

  async function checkEmptyTables(failures) {
    for (const t of mustBeEmpty) {
      const r = await anonRows(`${encodeURIComponent(t)}?select=*&limit=1`);
      if (!r.blocked && r.rows.length > 0) {
        failures.push({ level: "critical", table: t, msg: `anon 讀到 ${r.rows.length}+ 列（應為 0）— 敏感資料外洩` });
      }
    }
  }

  async function checkForbiddenColumns(failures) {
    for (const [t, col] of forbiddenColumns) {
      // not.is.null 確保測到「真的有值」的列，避免剛好抓到該欄為 null 的列漏判
      const r = await anonRows(`${encodeURIComponent(t)}?select=${col}&${col}=not.is.null&limit=1`);
      if (!r.blocked && r.rows.some((x) => x && x[col] != null)) {
        failures.push({ level: "high", table: t, column: col, msg: `anon 讀得到敏感欄位 ${t}.${col}` });
      }
    }
  }

  async function checkForbiddenRows(failures) {
    for (const [t, filter, label] of forbiddenRows) {
      const r = await anonRows(`${encodeURIComponent(t)}?select=id&${filter}&limit=1`);
      if (!r.blocked && r.rows.length > 0) {
        failures.push({ level: "high", table: t, msg: `anon 讀得到「${label || filter}」（應為 0）` });
      }
    }
  }

  async function detectUnknownExposed(failures) {
    if (!serviceKey) return;
    const spec = await req("", { apikey: serviceKey, Authorization: `Bearer ${serviceKey}` });
    const defs = spec.body && spec.body.definitions;
    if (!defs) return;
    const known = new Set([...knownPublic, ...mustBeEmpty]);
    for (const t of Object.keys(defs)) {
      if (known.has(t)) continue;
      const r = await anonRows(`${encodeURIComponent(t)}?select=*&limit=1`);
      if (!r.blocked && r.rows.length > 0) {
        failures.push({ level: "warn", table: t, msg: `新表 anon 讀得到，但未在 contract 白/黑名單中 — 請歸類（公開? 該鎖?）` });
      }
    }
  }

  /** 執行掃描。回傳 { ok:boolean, failures:Array<{level,table,column?,msg}> } */
  async function scan() {
    const failures = [];
    await checkEmptyTables(failures);
    await checkForbiddenColumns(failures);
    await checkForbiddenRows(failures);
    await detectUnknownExposed(failures);
    return { ok: failures.length === 0, failures };
  }

  return { scan, base };
}

/** 把 result 印成人看得懂的報告，回傳建議退出碼（0 全綠 / 1 有 critical|high） */
function report(result, log = console.log) {
  if (result.ok) {
    log("✅ 全綠：anon 撈不到任何敏感表/欄位。");
    return 0;
  }
  const icon = { critical: "🔴", high: "🔴", warn: "🟠" };
  log(`❌ 發現 ${result.failures.length} 個問題：\n`);
  for (const f of result.failures) log(`  ${icon[f.level] || "🔴"} [${f.table}] ${f.msg}`);
  const hard = result.failures.some((f) => f.level === "critical" || f.level === "high");
  return hard ? 1 : 0;
}

/** 從 config 物件 + 環境變數跑一次並印報告；回傳退出碼。給 CLI/hook 用。 */
async function runCli(config = {}, env = process.env) {
  const url = config.url || env.SUPABASE_URL || env.NEXT_PUBLIC_SUPABASE_URL || env.VITE_SUPABASE_URL;
  const anonKey =
    config.anonKey || env.SUPABASE_ANON_KEY || env.NEXT_PUBLIC_SUPABASE_ANON_KEY || env.VITE_SUPABASE_PUBLISHABLE_KEY;
  const serviceKey = config.serviceKey || env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !anonKey) {
    console.error("⚠️  缺 SUPABASE_URL / SUPABASE_ANON_KEY，無法掃描（不擋，退出碼 2）");
    return 2;
  }
  console.log("🔍 用 anon(未登入)掃描 Supabase 敏感外洩…\n");
  const guard = createGuard({ url, anonKey, serviceKey, contract: config.contract, timeoutMs: config.timeoutMs });
  const result = await guard.scan();
  return report(result);
}

/** pre-push hook 內容（sh）。安裝到 .git/hooks/pre-push 即可 push 前自動擋。 */
const PRE_PUSH_HOOK = `#!/bin/sh
# 🔒 supabase-guard: push 前自動掃 anon 外洩；有外洩就擋 push（= 擋部署）。
# 緊急略過：SKIP_SECURITY_SCAN=1 git push ...
if [ "$SKIP_SECURITY_SCAN" = "1" ]; then echo "⚠️  跳過資安掃描"; exit 0; fi
node -e "require('supabase-guard').runCli(require('./supabase-guard.config.js')).then(c=>process.exit(c))"
if [ "$?" = "1" ]; then echo "❌ 偵測到 anon 外洩，已擋下 push。修好或 SKIP_SECURITY_SCAN=1 略過。"; exit 1; fi
exit 0
`;

/** 安裝 pre-push hook 到指定 git repo 根目錄 */
function installHook(gitRoot = process.cwd()) {
  const fs = require("fs");
  const path = require("path");
  const hooksDir = path.join(gitRoot, ".git", "hooks");
  if (!fs.existsSync(hooksDir)) throw new Error(`找不到 ${hooksDir}（這裡是 git repo 嗎?）`);
  const dest = path.join(hooksDir, "pre-push");
  fs.writeFileSync(dest, PRE_PUSH_HOOK, { mode: 0o755 });
  try { fs.chmodSync(dest, 0o755); } catch {}
  return dest;
}

module.exports = createGuard;
module.exports.createGuard = createGuard;
module.exports.report = report;
module.exports.runCli = runCli;
module.exports.installHook = installHook;
module.exports.PRE_PUSH_HOOK = PRE_PUSH_HOOK;
