// 範例：node example.js
//
// 設好 SUPABASE_URL / SUPABASE_ANON_KEY（選填 SUPABASE_SERVICE_ROLE_KEY）就會真的掃你的 DB；
// 沒設就只印出「契約長怎樣 + API 怎麼用」，仍可 node example.js 跑不會爆。
const { createGuard, report, runCli } = require("./index");

// ── 你的資安契約：把「哪些表/欄位絕對不能被 anon(未登入)讀到」寫下來 ──
const contract = {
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
  // 已知「公開沒關係」的表（偵測新表未申報時排除，需 serviceKey 才會跑）
  knownPublic: ["courses", "products", "sections", "articles", "reviews"],
};

async function main() {
  const url = process.env.SUPABASE_URL || process.env.NEXT_PUBLIC_SUPABASE_URL;
  const anonKey = process.env.SUPABASE_ANON_KEY || process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;

  if (!url || !anonKey) {
    console.log("ℹ️  未設 SUPABASE_URL / SUPABASE_ANON_KEY —— 只示範用法，不實際連線。\n");
    console.log("契約範例：");
    console.log(JSON.stringify(contract, null, 2));
    console.log("\n實際掃描：");
    console.log("  SUPABASE_URL=... SUPABASE_ANON_KEY=... node example.js");
    return;
  }

  // 用法 A：直接拿 createGuard 自己處理結果
  const guard = createGuard({
    url,
    anonKey,
    serviceKey: process.env.SUPABASE_SERVICE_ROLE_KEY, // 選填：偵測新表未申報
    contract,
  });
  const result = await guard.scan();
  const code = report(result); // 印報告 + 回傳退出碼(0 全綠 / 1 有外洩)
  process.exit(code);

  // 用法 B（給 CLI/hook）：一行搞定 —— 從 env 讀 key、跑、印、回退出碼
  // process.exit(await runCli({ contract }));
}

main().catch((e) => {
  console.error("supabase-guard 掃描失敗：", e.message);
  process.exit(2);
});
