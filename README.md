# supabase-guard

**用 anon key 掃 Supabase 資料庫敏感外洩(RLS/欄位授權漏鎖)+ pre-push hook 紅燈擋部署。任何前端直連 Supabase 的專案換掉該鎖清單就能用。** 零依賴、框架無關。

## 安裝

```bash
npm i github:Jeffrey0117/supabase-guard   # 或直接複製 index.js
```

## 用法

```js
const create = require('supabase-guard');
const x = create({ /* opts */ });
```

## API

TODO

## License

MIT © Jeffrey0117
