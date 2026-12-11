from flask import Flask, jsonify, request
from werkzeug.security import generate_password_hash, check_password_hash
from flask_cors import CORS
import sqlite3
import uuid
import re
import os
import secrets

app = Flask(__name__)
CORS(app)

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
    conn = sqlite3.connect('member.db')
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
            ("admin", generate_password_hash(password), "admin@admin.com", "super_admin")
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
    conn = sqlite3.connect("member.db")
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
    conn = sqlite3.connect('member.db')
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
        if data is None:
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
    conn = sqlite3.connect("member.db")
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

    conn = sqlite3.connect("member.db")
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
    conn = sqlite3.connect('member.db')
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
    conn = sqlite3.connect('member.db')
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
    conn = sqlite3.connect('member.db')
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET email=? WHERE id=?", (data['email'], id))
    if cursor.rowcount == 0:
        conn.close()
        return jsonify({"error": "查無此會員"}), 404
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
    conn = sqlite3.connect('member.db')
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET password=?,auth_token=NULL WHERE id=?",
                   (generate_password_hash(data['password']), id))
    if cursor.rowcount == 0:
        conn.close()
        return jsonify({"error": "查無此會員"}), 404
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
    conn = sqlite3.connect('member.db')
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
    conn.commit()
    conn.close()
    return jsonify({"message": "會員等級更新成功，請目標會員重新登入", "id": id, "role": data['role']}), 200

# 刪除會員API /member/id DELETE
@app.route('/member/<int:id>', methods=['DELETE'])
def member_delete(id):
    user = check_auth_token()
    if user is None:
        return jsonify({"error": "請先登入會員"}), 401
    conn = sqlite3.connect('member.db')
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

init_db()
if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=True, port=4004)