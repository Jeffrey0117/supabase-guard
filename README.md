# supabase-guard 🔒

**用 anon key 掃 Supabase 資料庫敏感外洩(RLS/欄位授權漏鎖)+ pre-push hook 紅燈擋部署。** 零依賴（node 18+ 內建 fetch）、框架無關。

## 為什麼需要

前端直連 Supabase 時，**anon key 是公開的**（就印在你的 JS bundle 裡）。這代表每一張表的安全 100% 靠它自己的 RLS / 欄位授權設定。只要有一張表忘了鎖、或一條 policy 改壞，敏感資料（學生 email、金流回調、營收、付費影片網址…）就會靜靜外洩——**畫面完全正常、沒有任何報錯**，你不主動拿 anon key 去掃就永遠不會發現。

`supabase-guard` 把「哪些表/欄位絕對不能被 anon 讀到」寫成**可執行的契約**，用真的 anon key 去打 REST API 驗證，任何一條破功就紅燈；接上 pre-push hook 後，紅燈直接擋掉 push（= 擋掉部署）。

> 出身：從一個多租戶課程平台的實戰資安稽核抽出來的。當初用 anon key 掃全庫 120 張表，抓到 40 張可讀、其中 10 個是學生 PII / 付款繞過 / 付費內容裸奔。補完後把「掃描」這件事做成每次部署都跑的自動檢查——就是這個 kit。

## 安裝

```bash
npm i github:Jeffrey0117/supabase-guard
```

## 快速開始

**1) 寫一份契約 `supabase-guard.config.js`（放專案根目錄）：**

```js
module.exports = {
  // key 從環境變數自動讀（SUPABASE_URL / SUPABASE_ANON_KEY / SUPABASE_SERVICE_ROLE_KEY，
  // 也吃 NEXT_PUBLIC_* / VITE_*）。secret 一律注入，不寫死在這。
  contract: {
    // 這些表 anon 一列都不能讀到（PII / 金流 / 名單 / 內部）
    mustBeEmpty: ["enrollments", "profiles", "orders", "payments", "leads", "webhook_requests"],

    // [表, 欄位]：anon 不能讀到「有值」的這個欄（付費影片/下載網址/付費全文/內部備註）
    forbiddenColumns: [
      ["lessons", "video_url"],
      ["product_files", "file_url"],
      ["articles", "content"],
    ],

    // [表, PostgREST 過濾, 說明]：anon 不能讀到符合條件的列（如未審核評論）
    forbiddenRows: [["reviews", "status=neq.approved", "未審核評論"]],

    // 已知「公開沒關係」的表（需 serviceKey 才會跑「新表未申報」偵測，把這些排除）
    knownPublic: ["courses", "products", "sections", "articles", "reviews"],
  },
};
```

**2) 加個 npm script：**

```json
{ "scripts": { "security:scan": "node -e \"require('supabase-guard').runCli(require('./supabase-guard.config.js')).then(c=>process.exit(c))\"" } }
```

```bash
SUPABASE_URL=... SUPABASE_ANON_KEY=... npm run security:scan
```

**3) 裝 pre-push hook（push 前自動掃，紅燈擋 push = 擋部署）：**

```js
// scripts/install-guard-hook.js
require("supabase-guard").installHook(process.cwd());
```

```bash
node scripts/install-guard-hook.js   # clone 後跑一次
# 緊急略過：SKIP_SECURITY_SCAN=1 git push ...
```

## 契約三種規則

| 規則 | 用途 | 破功條件 | 等級 |
|---|---|---|---|
| `mustBeEmpty` | 整張表 anon 都不該讀到（PII/金流/名單/內部） | anon 讀到 ≥1 列 | 🔴 擋 push |
| `forbiddenColumns` | 表可公開讀，但某欄不行（付費影片/下載/全文/備註） | anon 讀到該欄有值的列 | 🔴 擋 push |
| `forbiddenRows` | 表可公開讀，但某些列不行（未審核/草稿） | anon 讀到符合過濾的列 | 🔴 擋 push |
| （自動）新表未申報 | 有 serviceKey 時，列出全表比對，抓到「可讀但沒歸類」的 | — | 🟠 只警告，不擋 |

## 修法（PostgREST/Postgres 常見坑）

- **整表 anon 收回**：`REVOKE SELECT ON <table> FROM anon;`（改由 server 用 service role 存取）
- **欄位級別**：光 `REVOKE SELECT (col) ... FROM anon` **無效**——表級授權會蓋過欄位級 REVOKE。正解：先 `REVOKE SELECT ON <table> FROM anon;` 再 `GRANT SELECT (安全欄位清單) ON <table> TO anon;`
- **列級別**：用 RLS policy，例如 `USING (status = 'approved' OR user_id = auth.uid() OR <是 owner>)`
- ⚠️ **收回欄位後**，任何「anon 角色跑 `select("*")`」的程式碼都會 401——記得那些讀取改用 server action（service role 讀出來後自己遮罩）或明列安全欄位。

## API

```js
const { createGuard, report, runCli, installHook, PRE_PUSH_HOOK } = require("supabase-guard");

// 低階：自己拿結果
const guard = createGuard({ url, anonKey, serviceKey, contract });
const result = await guard.scan();  // { ok:boolean, failures:[{level,table,column?,msg}] }
const code = report(result);        // 印報告 + 回傳退出碼(0 全綠 / 1 有 critical|high)

// 高階：一行搞定（CLI/hook 用），從 env 讀 key
process.exit(await runCli({ contract }));

// 裝 hook
installHook(process.cwd());
```

- `level`：`critical`（mustBeEmpty）/ `high`（欄位/列）/ `warn`（新表未申報，不擋）。退出碼只在有 critical|high 時為 1。
- key 一律注入或走環境變數，kit 內**不 fallback 公開值**。

## License

MIT © Jeffrey0117
