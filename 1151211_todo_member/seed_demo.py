# 僅本機測試：不覆蓋既有帳號、密碼或待辦。
import os
from contextlib import closing
from app_members_phase2 import connect_db, generate_password_hash

password = os.getenv('DEMO_PASSWORD')
if not password:
    raise SystemExit('請先設定 DEMO_PASSWORD 環境變數')
from app_members_phase2 import valid_password
if not valid_password(password):
    raise SystemExit('DEMO_PASSWORD 不符合密碼格式')
accounts = [
    ('manager01', 'admin', ['檢查待辦清單', '整理會員回報']),
    ('member01', 'member', ['完成 Vue 練習', '整理學習筆記']),
    ('member02', 'member', ['測試 Flask API', '修改表單驗證']),
]
with closing(connect_db()) as conn, conn:
    for username, role, titles in accounts:
        row = conn.execute('SELECT id,role FROM users WHERE username=?',(username,)).fetchone()
        if row is None:
            cur = conn.execute('INSERT INTO users(username,password,email,role) VALUES (?,?,?,?)',(username,generate_password_hash(password),username+'@example.com',role))
            uid = cur.lastrowid
        else:
            uid = row[0]
            if row[1] != role:
                print(f'{username} 已存在，角色不同，略過（請使用會員 API 調整）')
                continue
        for i,title in enumerate(titles):
            if not conn.execute('SELECT 1 FROM todos WHERE user_id=? AND title=?',(uid,title)).fetchone():
                conn.execute('INSERT INTO todos(user_id,title,completed) VALUES (?,?,?)',(uid,title,int(i==1)))
    row=conn.execute("SELECT id FROM users WHERE role='super_admin'").fetchone()
    if row and not conn.execute('SELECT 1 FROM todos WHERE user_id=?',(row[0],)).fetchone():
        conn.execute('INSERT INTO todos(user_id,title) VALUES (?,?)',(row[0],'檢查系統權限'))
print('示範資料建立完成')
