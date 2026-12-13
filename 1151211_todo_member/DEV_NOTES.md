# 會員待辦管理系統｜使用手冊與注意事項

> 適用版本：第五階段驗收完成版（Port 4004）

## 1. 啟動專案

首次安裝套件：

```powershell
pip install flask flask-cors werkzeug
```

在後端專案資料夾執行：

```powershell
$env:RESET_DEV_MODE = "1"
python app_members_phase2.py
```

- API：`http://127.0.0.1:4004`
- 前端：使用 Live Server 開啟 `Vuejs_todos_with_member.html`。

## 2. 預設測試帳號

| 帳號 | 初始密碼 | Email | 等級 |
|---|---|---|---|
| admin | Admin123456 | admin@admin.com | super_admin |
| manager01 | Test123456 | manager01@example.com | admin |
| member01 | Test123456 | member01@example.com | member |
| member02 | Test123456 | member02@example.com | member |

以上為依本手冊重置資料庫後的初始帳密，僅供本機測試。

## 3. 會員權限

| 功能 | 預設管理員 | 一般管理員 | 一般會員 |
|---|---|---|---|
| 查看、替他人新增待辦 | 可以 | 可以（不含預設管理員） | 不可 |
| 修改、刪除他人待辦 | 可以 | 不可 | 不可 |
| 勾選他人待辦 | 不可 | 不可 | 不可 |
| 查看其他會員 | 可以 | 可以（不含預設管理員） | 不可 |
| 修改他人 Email | 可以 | 不可 | 不可 |
| 修改他人密碼 | 不可 | 不可 | 不可 |
| 修改他人等級、刪除他人帳號 | 可以 | 不可 | 不可 |

預設管理員不可被刪除或變更等級。所有人只能勾選自己的待辦。

## 4. 忘記密碼

- **僅限 `member01`、`member02` 使用**，Email 須符合預設資料，等級須為 `member`。
- 驗證碼直接顯示於網頁，不會寄送 Email。
- 有效期限 15 分鐘，60 秒內不可重複申請，僅能成功使用一次。
- 重設後舊 Token 失效，須重新登入。
- 此為展示功能，不適用於正式會員的身分驗證。

## 5. 重置資料庫

1. 按 `Ctrl + C` 停止 Flask。
2. 在專案資料夾備份原本的資料庫：

```powershell
Rename-Item member.db member_backup.db
```

若備份檔已存在，請改用其他檔名；若尚無資料庫，直接跳過此步驟。

3. 建立新的資料庫及示範資料：

```powershell
$env:DEFAULT_ADMIN_PASSWORD = "Admin123456"
$env:DEMO_PASSWORD = "Test123456"
python seed_demo.py
```

4. 重新啟動 Flask：

```powershell
$env:RESET_DEV_MODE = "1"
python app_members_phase2.py
```

**注意：** 單獨執行 `seed_demo.py` 只會補充示範資料，不會重置現有資料。重置後原本的會員、密碼及待辦不會保留於新的資料庫，但仍可從備份找回。

## 6. 表單驗證

| 欄位 | 規則 |
|---|---|
| 帳號 | 3～20 字，英文、數字、底線，不可重複 |
| 密碼 | 8～64 字，至少包含英文及數字，不含空白 |
| Email | 合法格式，最多 254 字 |
| 確認密碼 | 與密碼一致 |
| 待辦文字 | 去除前後空白後 1～100 字，不含控制字元 |

會員表單使用 `blur` 事件，離開欄位後才驗證並顯示勾叉。

## 7. 常見問題

| 問題 | 處理方式 |
|---|---|
| API 無法連線 | 確認 Flask 已啟動、Port 為 4004 |
| 忘記密碼無法使用 | 確認帳號、Email、等級及 `RESET_DEV_MODE` |
| Token 失效 | 重新登入 |
| 看不到其他人的待辦 | 確認目前會員權限 |
| 他人新增的待辦未顯示 | 按 F5 重新整理 |
| 刪除會員 | 該會員待辦也會一併刪除 |
| 關閉分頁 | `sessionStorage` 登入狀態通常會清除 |

## 8. 尚未完成的優化事項

- [ ] 模擬驗證碼預設啟用（仍限 member01、member02）。
- [ ] 首次啟動自動建立示範資料。
- [ ] 安全性檢查。
- [ ] RWD 與介面優化。
- [ ] 程式碼整理。
- [ ] Render 後端、GitHub Pages 前端部署。
