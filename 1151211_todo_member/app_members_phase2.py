from flask import Flask, jsonify, request
from werkzeug.security import generate_password_hash, check_password_hash
from flask_cors import CORS
import sqlite3
import uuid
import re
import os
import secrets
import hashlib
import time
from contextlib import closing

app = Flask(__name__)
CORS(app)

# 固定資料庫位置，避免從不同工作目錄啟動時建立不同 DB
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'member.db')

def connect_db(_name='member.db'):
    conn = sqlite3.connect(DB_PATH)
    conn.execute('PRAGMA foreign_keys = ON')
    return conn

# v1：會員驗證規則（註冊、修改 Email、修改密碼使用）
USERNAME_REGEX = re.compile(r"^[A-Za-z0-9_]{3,20}$")
PASSWORD_REGEX = re.compile(r"^(?=.*[A-Za-z])(?=.*[0-9])[^\s]{8,64}$")
EMAIL_REGEX = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def valid_username(value):
    return isinstance(value, str) and bool(USERNAME_REGEX.fullmatch(value))


def valid_password(value):
    return isinstance(value, str) and bool(PASSWORD_REGEX.fullmatch(value))


def valid_email(value):
    return isinstance(value, str) and len(value) <= 254 and bool(EMAIL_REGEX.fullmatch(value))


def is_super_admin(user):
    return user is not None and user["role"] == "super_admin"


def is_admin(user):
    return user is not None and user["role"] in ("super_admin", "admin")


# 初始化資料庫：將原有 username=admin 升為 super_admin
# 既有 admin 的密碼不更動，避免中斷現有開發環境；正式部署前請更換弱密碼。
def init_db():
    conn = connect_db('member.db')
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        password TEXT NOT NULL,
        email TEXT NOT NULL,
        auth_token TEXT,
        role TEXT NOT NULL DEFAULT 'member',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )''')
    cursor.execute("""CREATE TABLE IF NOT EXISTS todos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN (0,1)),
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )""")
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_todos_user ON todos(user_id)')
    cursor.execute("""CREATE TABLE IF NOT EXISTS password_resets (
        user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at INTEGER NOT NULL,
        requested_at INTEGER NOT NULL
    )""")
    cursor.execute("SELECT id, role FROM users WHERE username = ?", ("admin",))
    row = cursor.fetchone()
    if row is None:
        password = os.environ.get("DEFAULT_ADMIN_PASSWORD")
        if not password:
            password = secrets.token_urlsafe(18)
            print("[開發環境] 首次建立預設管理員 admin，隨機密碼：", password)
            print("請保存密碼並於部署前設定環境變數 DEFAULT_ADMIN_PASSWORD")
        cursor.execute(
            "INSERT INTO users (username, password, email, role) VALUES (?,?,?,?)",
            ("admin", generate_password_hash(password), os.getenv("DEFAULT_ADMIN_EMAIL", "admin@admin.com"), "super_admin")
        )
    elif row[1] != "super_admin":
        cursor.execute("UPDATE users SET role = 'super_admin', auth_token = NULL WHERE id = ?", (row[0],))
    conn.commit()
    conn.close()


# 驗證 Auth_Token
def check_auth_token():
    # 從postman的Header取得 Auth Token
    auth_token = request.headers.get("Auth-Token")
    if not auth_token:
        return None

    # 查詢這筆auth_token所對應到的會員
    conn = connect_db("member.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, role FROM users WHERE auth_token = ?", (auth_token,))
    row = cursor.fetchone()
    conn.close()

    if row is None:
        return None

    user = {
        "id" : row[0],
        "username" : row[1],
        "email" : row[2],
        "role" : row[3]
    }

    return user


@app.route('/info')
def info():
    # 身分驗證 確認auth_token是否合法
    login_user = check_auth_token()

    if login_user is None:
        return jsonify({"error" : "請先登入會員，才能測試info API"}), 401

    return jsonify({"message" : "API運作正常", "login_user" : login_user})


# 提前檢查帳號是否可用（註冊及管理員新增會員共用）
@app.route('/member/check-username', methods=['GET'])
def member_check_username():
    username = request.args.get('username', '')
    if not valid_username(username):
        return jsonify(error='帳號限3～20位英文、數字或底線'), 400

    with closing(connect_db()) as conn:
        row = conn.execute(
            'SELECT id FROM users WHERE username = ?', (username,)
        ).fetchone()

    available = row is None
    return jsonify(
        available=available,
        message='此帳號可以使用' if available else '此帳號已經存在'
    ), 200


# 會員註冊 API /member POST
@app.route('/member', methods=['POST'])
def member_add():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "請傳送JSON物件格式資料"}), 400
    username = data.get("username")
    password = data.get("password")
    email = data.get("email")
    if not valid_username(username):
        return jsonify({"error": "帳號限3～20位英文、數字或底線"}), 400
    if not valid_password(password):
        return jsonify({"error": "密碼限8～64字，不可含空白，至少包含英文字母及數字"}), 400
    if not valid_email(email):
        return jsonify({"error": "Email格式不正確"}), 400
    conn = connect_db('member.db')
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
    if cursor.fetchone():
        conn.close()
        return jsonify({"error": "此帳號已經存在"}), 409
    cursor.execute("INSERT INTO users (username,password,email,role) VALUES (?,?,?,?)",
                   (username, generate_password_hash(password), email, 'member'))
    conn.commit()
    conn.close()
    return jsonify({"message": "會員註冊成功", "username": username, "role": "member"}), 201

# 會員登入API /member/id
@app.route('/member/login', methods=['POST'])
def member_login():
    try:
        data = request.get_json()
        if not isinstance(data, dict):
            raise ValueError
    except Exception:
        return jsonify({"error": "請傳送JSON格式的資料"}), 400

    username = data.get("username")
    password = data.get("password")

    # 資料驗證
    if username is None or not isinstance(username, str):
        return jsonify({"error" : "使用者名稱不符合格式"}), 400
    if password is None or not isinstance(password, str):
        return jsonify({"error" : "密碼不符合格式"}), 400

    # 先查詢帳號存在，再比對密碼
    conn = connect_db("member.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, password ,email, role, created_at FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()

    if row is None:
        conn.close()
        return jsonify({"error" : "帳號密碼錯誤"}), 400

    # 比對密碼
    # check_password_hash(加密過的密碼, 使用者輸入的密碼)
    if not check_password_hash(row[2], password):
        conn.close()
        return jsonify({"error" : "帳號密碼錯誤"}), 400

    # 產生auth token
    auth_token = uuid.uuid4().hex

    # 將auth token 更新至資料庫
    cursor.execute("UPDATE users SET auth_token = ? WHERE id = ?", (auth_token, row[0]))
    conn.commit()
    conn.close()

    user = {
        "id" : row[0],
        "username" : row[1],
        "email" : row[3],
        "role" : row[4],
        "created_at" : row[5],
        "auth_token" : auth_token
    }
    return jsonify({"message" : "登入成功", "user": user}), 200

@app.route("/member/logout", methods=["POST"])
def member_logout():
    # 確認身分驗證
    login_user =  check_auth_token()

    if login_user is None:
        return jsonify({"error" : "請先登入會員"}), 401

    conn = connect_db("member.db")
    cursor = conn.cursor()

    # 將目前登入會員的auth_token設為NULL
    cursor.execute("UPDATE users SET auth_token = NULL WHERE id = ?", (login_user["id"],))
    conn.commit()
    conn.close()

    return jsonify({"message" : "登出成功"}), 200


# 前端驗證登入狀態API /member/checktoken GET
# 例如網頁更新、關閉後重啟瀏覽器等等，前端需要重新驗證會員登入狀態
@app.route("/member/checktoken", methods=["GET"])
def member_checktoken():
    # 確認身分驗證
    login_user =  check_auth_token()

    if login_user is None:
        return jsonify({"error" : "登入狀態失效，請重新登入"}), 401

    return jsonify({
        "message" : "登入狀態正常",
        "user" : login_user
    })


# 查詢所有會員API /member GET (僅限admin)
@app.route('/member', methods=['GET'])
def member_get_all():
    user = check_auth_token()
    if user is None:
        return jsonify({"error": "請先登入會員"}), 401
    if not is_admin(user):
        return jsonify({"error": "沒有管理權限"}), 403
    conn = connect_db('member.db')
    cursor = conn.cursor()
    if is_super_admin(user):
        cursor.execute("SELECT id,username,email,role,created_at FROM users")
    else:
        cursor.execute("SELECT id,username,email,role,created_at FROM users WHERE role != 'super_admin'")
    rows = cursor.fetchall()
    conn.close()
    return jsonify({"message": "取得所有會員資料成功", "members": [
        {"id":r[0],"username":r[1],"email":r[2],"role":r[3],"created_at":r[4]}
        for r in rows
    ]}), 200

# 查詢單一會員API /member/id GET (僅限admin或本人)
@app.route('/member/<int:id>', methods=['GET'])
def member_get_one(id):
    user = check_auth_token()
    if user is None:
        return jsonify({"error": "請先登入會員"}), 401
    conn = connect_db('member.db')
    cursor = conn.cursor()
    cursor.execute("SELECT id,username,email,role,created_at FROM users WHERE id = ?", (id,))
    row = cursor.fetchone()
    conn.close()
    if row is None:
        return jsonify({"error": "查無此會員"}), 404
    if user['id'] != id and (not is_admin(user) or (row[3]=='super_admin' and not is_super_admin(user))):
        return jsonify({"error": "沒有查詢此會員的權限"}), 403
    return jsonify({"message": "取得查詢會員資料成功", "members": {
        "id":row[0],"username":row[1],"email":row[2],"role":row[3],"created_at":row[4]
    }}), 200

# 修改會員基本資料API /member/id PATCH（僅限admin或本人、只允許更新email）
@app.route('/member/<int:id>', methods=['PATCH'])
def member_upadte(id):
    user = check_auth_token()
    if user is None:
        return jsonify({"error": "請先登入會員"}), 401
    if user['id'] != id and not is_super_admin(user):
        return jsonify({"error": "只有本人或預設管理員可修改Email"}), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not valid_email(data.get('email')):
        return jsonify({"error": "Email格式不正確"}), 400
    conn = connect_db('member.db')
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET email=? WHERE id=?", (data['email'], id))
    if cursor.rowcount == 0:
        conn.close()
        return jsonify({"error": "查無此會員"}), 404
    cursor.execute("DELETE FROM password_resets WHERE user_id=?", (id,))
    conn.commit()
    conn.close()
    return jsonify({"message": "會員更新成功", "id": id, "email": data['email']}), 200

# 修改會員密碼API /member/id/password PATCH（僅限本人）
@app.route('/member/<int:id>/password', methods=['PATCH'])
def member_upadte_password(id):
    user = check_auth_token()
    if user is None:
        return jsonify({"error": "請先登入會員"}), 401
    if user['id'] != id:
        return jsonify({"error": "只有本人可以修改密碼"}), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not valid_password(data.get('password')):
        return jsonify({"error": "密碼限8～64字，不可含空白，至少包含英文字母及數字"}), 400
    conn = connect_db('member.db')
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET password=?,auth_token=NULL WHERE id=?",
                   (generate_password_hash(data['password']), id))
    if cursor.rowcount == 0:
        conn.close()
        return jsonify({"error": "查無此會員"}), 404
    cursor.execute("DELETE FROM password_resets WHERE user_id=?", (id,))
    conn.commit()
    conn.close()
    return jsonify({"message": "密碼更新成功，請重新登入", "id": id}), 200

# 修改會員等級API /member/id/role PATCH（僅限Admin）
@app.route('/member/<int:id>/role', methods=['PATCH'])
def member_upadte_role(id):
    user = check_auth_token()
    if user is None:
        return jsonify({"error": "請先登入會員"}), 401
    if not is_super_admin(user):
        return jsonify({"error": "僅預設管理員可修改會員等級"}), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get('role') not in ('admin','member'):
        return jsonify({"error": "role只能是admin或member"}), 400
    conn = connect_db('member.db')
    cursor = conn.cursor()
    cursor.execute("SELECT username,role FROM users WHERE id=?", (id,))
    row = cursor.fetchone()
    if row is None:
        conn.close()
        return jsonify({"error": "查無此會員"}), 404
    if row[1] == 'super_admin' or row[0] == 'admin':
        conn.close()
        return jsonify({"error": "不可更改預設管理員等級"}), 403
    cursor.execute("UPDATE users SET role=?,auth_token=NULL WHERE id=?", (data['role'], id))
    cursor.execute("DELETE FROM password_resets WHERE user_id=?", (id,))
    conn.commit()
    conn.close()
    return jsonify({"message": "會員等級更新成功，請目標會員重新登入", "id": id, "role": data['role']}), 200

# 刪除會員API /member/id DELETE
@app.route('/member/<int:id>', methods=['DELETE'])
def member_delete(id):
    user = check_auth_token()
    if user is None:
        return jsonify({"error": "請先登入會員"}), 401
    conn = connect_db('member.db')
    cursor = conn.cursor()
    cursor.execute("SELECT username,role FROM users WHERE id=?", (id,))
    row = cursor.fetchone()
    if row is None:
        conn.close()
        return jsonify({"error": "查無此會員"}), 404
    if row[1] == 'super_admin' or row[0] == 'admin':
        conn.close()
        return jsonify({"error": "不可刪除預設管理員"}), 403
    if user['id'] != id and not is_super_admin(user):
        conn.close()
        return jsonify({"error": "無權刪除其他會員"}), 403
    cursor.execute("DELETE FROM users WHERE id=?", (id,))
    conn.commit()
    conn.close()
    return jsonify({"message": "會員刪除成功", "id": id}), 200


# ===== 忘記密碼：僅限本機虛構示範帳號 =====
# 不寄信。六位數為畫面展示碼，不是實際 Email 所有權驗證。
# 僅允許明確啟用的本機模式，且限定專用測試帳號。
DEMO_RESET_USERS = {"member01": "member01@example.com", "member02": "member02@example.com"}

def reset_demo_enabled():
    return os.getenv('RESET_DEV_MODE') == '1' and request.remote_addr in ('127.0.0.1', '::1')

@app.route('/member/forgot-password', methods=['POST'])
def forgot_password():
    if not reset_demo_enabled():
        return jsonify(error='密碼重設僅供本機示範，請啟用 RESET_DEV_MODE'), 503
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not valid_username(data.get('username')) or not valid_email(data.get('email')):
        return jsonify(error='請輸入合法帳號與Email'), 400
    username, email = data['username'], data['email']
    now = int(time.time())
    with closing(connect_db()) as conn, conn:
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute('SELECT id,email,role FROM users WHERE username=?', (username,)).fetchone()
        if not row or row[1] != email:
            return jsonify(error='帳號或Email不正確'), 400
        if row[2] != 'member' or DEMO_RESET_USERS.get(username) != email:
            return jsonify(error='此功能僅支援指定的虛構示範會員'), 403
        old = conn.execute('SELECT requested_at FROM password_resets WHERE user_id=?', (row[0],)).fetchone()
        if old and now-old[0] < 60:
            return jsonify(error='請等待60秒後再取得驗證碼', retry_after=60-(now-old[0])), 429
        # 六位數展示碼與高熵重設識別碼分開，避免短碼全域碰撞。
        code = f'{secrets.randbelow(1000000):06d}'
        challenge = secrets.token_urlsafe(32)
        digest = hashlib.sha256((challenge+':'+code).encode()).hexdigest()
        conn.execute('INSERT OR REPLACE INTO password_resets VALUES (?,?,?,?)', (row[0], digest, now+900, now))
    return jsonify(message='帳號與Email驗證成功，已產生模擬驗證碼', code=code, challenge=challenge, expires_in=900, demo=True), 200

@app.route('/member/reset-password', methods=['POST'])
def reset_password():
    if not reset_demo_enabled():
        return jsonify(error='密碼重設僅供本機示範'), 503
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not valid_password(data.get('password')):
        return jsonify(error='密碼限8～64字，不可含空白，至少包含英文字母及數字'), 400
    challenge, code = data.get('challenge'), data.get('code')
    if not isinstance(challenge, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', challenge) or not isinstance(code, str) or not re.fullmatch(r'[0-9]{6}', code):
        return jsonify(error='驗證碼格式錯誤'), 400
    digest = hashlib.sha256((challenge+':'+code).encode()).hexdigest()
    with closing(connect_db()) as conn, conn:
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute('SELECT u.id,u.username,u.email,u.role FROM password_resets p JOIN users u ON u.id=p.user_id WHERE p.token_hash=? AND p.expires_at>?', (digest, int(time.time()))).fetchone()
        if not row:
            return jsonify(error='驗證碼錯誤、已使用或已過期'), 400
        if row[3] != 'member' or DEMO_RESET_USERS.get(row[1]) != row[2]:
            return jsonify(error='此功能僅支援指定的虛構示範會員'), 403
        conn.execute('UPDATE users SET password=?,auth_token=NULL WHERE id=?', (generate_password_hash(data['password']), row[0]))
        conn.execute('DELETE FROM password_resets WHERE user_id=?', (row[0],))
    return jsonify(message='密碼重設成功，請重新登入'), 200

# ===== 待辦事項 API =====
TODO_REGEX = re.compile(r'[^\x00-\x1f\x7f-\x9f]{1,100}')
TODO_SELECT = """SELECT t.id,t.user_id,u.username,u.role,t.title,t.completed,t.created_at,t.updated_at
                 FROM todos t JOIN users u ON t.user_id=u.id"""

def todo_json(row):
    return dict(id=row[0], user_id=row[1], username=row[2], owner_role=row[3], title=row[4], completed=bool(row[5]), created_at=row[6], updated_at=row[7])

def can_view(user, owner_id, owner_role):
    return user['id']==owner_id or is_super_admin(user) or (user['role']=='admin' and owner_role!='super_admin')

def can_edit(user, owner_id):
    return user['id']==owner_id or is_super_admin(user)

def valid_title(value):
    return isinstance(value,str) and bool(TODO_REGEX.fullmatch(value.strip()))

@app.route('/todos', methods=['GET'])
def todos_list():
    user = check_auth_token()
    if not user: return jsonify(error='請先登入會員'),401
    conditions, params = [], []
    if user['role']=='member':
        conditions.append('t.user_id=?'); params.append(user['id'])
    elif user['role']=='admin':
        conditions.append("u.role!='super_admin'")
    if 'user_id' in request.args:
        owner = request.args.get('user_id', type=int)
        if not owner or owner<1: return jsonify(error='user_id 格式錯誤'),400
        with closing(connect_db()) as conn:
            target=conn.execute('SELECT role FROM users WHERE id=?',(owner,)).fetchone()
        if not target: return jsonify(error='查無此會員'),404
        if not can_view(user,owner,target[0]): return jsonify(error='沒有查看此會員待辦的權限'),403
        conditions.append('t.user_id=?'); params.append(owner)
    status=request.args.get('status','all')
    if status not in ('all','active','completed'): return jsonify(error='status 格式錯誤'),400
    if status!='all':
        conditions.append('t.completed=?'); params.append(int(status=='completed'))
    sql=TODO_SELECT+(' WHERE '+' AND '.join(conditions) if conditions else '')+' ORDER BY t.id DESC'
    with closing(connect_db()) as conn:
        rows=conn.execute(sql,params).fetchall()
    return jsonify(message='取得待辦成功',todos=[todo_json(r) for r in rows]),200

@app.route('/todos', methods=['POST'])
def todo_add():
    user=check_auth_token()
    if not user: return jsonify(error='請先登入會員'),401
    data=request.get_json(silent=True)
    if not isinstance(data,dict) or not valid_title(data.get('title')): return jsonify(error='待辦文字須為1～100字，不可含控制字元'),400
    if set(data)-{'title','user_id'}: return jsonify(error='包含不允許的欄位'),400
    owner=data.get('user_id',user['id'])
    if type(owner) is not int or owner<1: return jsonify(error='user_id 格式錯誤'),400
    with closing(connect_db()) as conn, conn:
        target=conn.execute('SELECT role FROM users WHERE id=?',(owner,)).fetchone()
        if not target: return jsonify(error='查無此會員'),404
        if not can_view(user,owner,target[0]): return jsonify(error='沒有替此會員新增待辦的權限'),403
        cur=conn.execute('INSERT INTO todos(user_id,title) VALUES (?,?)',(owner,data['title'].strip()))
        row=conn.execute(TODO_SELECT+' WHERE t.id=?',(cur.lastrowid,)).fetchone()
    return jsonify(message='待辦新增成功',todo=todo_json(row)),201

@app.route('/todos/<int:id>', methods=['GET','PATCH','DELETE'])
def todo_one(id):
    user=check_auth_token()
    if not user: return jsonify(error='請先登入會員'),401
    with closing(connect_db()) as conn, conn:
        conn.execute('BEGIN IMMEDIATE')
        row=conn.execute(TODO_SELECT+' WHERE t.id=?',(id,)).fetchone()
        if not row: return jsonify(error='查無此待辦'),404
        if not can_view(user,row[1],row[3]): return jsonify(error='沒有查看此待辦的權限'),403
        if request.method=='GET': return jsonify(todo=todo_json(row)),200
        if not can_edit(user,row[1]): return jsonify(error='沒有修改或刪除此待辦的權限'),403
        if request.method=='DELETE':
            conn.execute('DELETE FROM todos WHERE id=?',(id,))
            return jsonify(message='待辦刪除成功'),200
        data=request.get_json(silent=True)
        if not isinstance(data,dict) or not data or set(data)-{'title','completed'}: return jsonify(error='僅允許修改title或completed'),400
        if 'completed' in data and user['id']!=row[1]: return jsonify(error='只能更改自己的待辦完成狀態'),403
        if 'title' in data and not valid_title(data['title']): return jsonify(error='待辦文字須為1～100字，不可含控制字元'),400
        if 'completed' in data and type(data['completed']) is not bool: return jsonify(error='completed必須為布林值'),400
        conn.execute('UPDATE todos SET title=?,completed=?,updated_at=CURRENT_TIMESTAMP WHERE id=?',(data.get('title',row[4]).strip(),int(data.get('completed',bool(row[5]))),id))
        updated=conn.execute(TODO_SELECT+' WHERE t.id=?',(id,)).fetchone()
    return jsonify(message='待辦更新成功',todo=todo_json(updated)),200

@app.route('/todos/completed', methods=['DELETE'])
def clear_completed():
    user=check_auth_token()
    if not user: return jsonify(error='請先登入會員'),401
    with closing(connect_db()) as conn, conn:
        cur=conn.execute('DELETE FROM todos WHERE user_id=? AND completed=1',(user['id'],))
        count=cur.rowcount
    return jsonify(message='已清除自己的已完成待辦',deleted=count),200


init_db()
if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=os.getenv("FLASK_DEBUG") == "1", port=4004)