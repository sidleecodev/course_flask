from flask import Flask, jsonify, request
from werkzeug.security import generate_password_hash, check_password_hash
from flask_cors import CORS
import sqlite3
import uuid

app = Flask(__name__)
CORS(app)

#自動建立資料庫
def init_db():
    conn = sqlite3.connect('member.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            email TEXT NOT NULL,
            auth_token TEXT,
            role TEXT NOT NULL DEFAULT 'member',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # 檢查預設會員是否存在
    cursor.execute("SELECT id FROM users WHERE username = ?", ("admin",))
    row = cursor.fetchone()

    if row is None:
        # 創建預設管理員 admin/admin role:admin
        username = "admin"
        password = "admin"
        email = "admin@admin.com"
        role = "admin"

        hashed_password = generate_password_hash(password)

        cursor.execute("INSERT INTO users (username, password, email, role) VALUES (?,?,?,?)", (username, hashed_password, email, role))

        print("預設管理員建立成功")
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
    # 從前端接收資料(JSON)
    try:
        data = request.get_json()
        if data is None:
            raise ValueError
    except Exception:
        return jsonify({"error": "請傳送JSON格式的資料"}), 400

    # 取得會員資訊
    username = data.get("username")
    password = data.get("password")
    email = data.get("email")

    # 資料驗證
    if username is None or not isinstance(username, str):
        return jsonify({"error" : "使用者名稱不符合格式"}), 400
    if password is None or not isinstance(password, str):
        return jsonify({"error" : "密碼不符合格式"}), 400
    if email is None or not isinstance(email, str):
        return jsonify({"error" : "電子信箱不符合格式"}), 400

    conn = sqlite3.connect("member.db")
    cursor = conn.cursor()

    # 檢查帳號是否已經存在
    cursor.execute("SELECT username FROM users WHERE username = ?", (username,))
    existing_username = cursor.fetchone()
    if existing_username:
        conn.close()
        return jsonify({
            "error" : "此帳號已經存在"
        }), 409

    hashed_password = generate_password_hash(password)

    cursor.execute("INSERT INTO users (username, password, email) VALUES (?, ?, ?)", (username, hashed_password, email))
    conn.commit()
    conn.close()

    return jsonify({
        "message" : "會員註冊成功",
        "username" : username,
        "role" : "member"
    }), 201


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
    # 身分驗證 確認auth_token是否合法
    login_user = check_auth_token()

    if login_user is None:
        return jsonify({"error" : "請先登入會員"}), 401

    # 權限控管(僅限admin)
    if login_user["role"] != "admin":
        return jsonify({"error" : "沒有管理權限"}), 401

    # 通過後才能查詢
    conn = sqlite3.connect('member.db')
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, role, created_at FROM users")
    rows = cursor.fetchall()
    conn.close()

    # 將撈取出來的資料轉成陣列(物件)
    users = []

    for row in rows:
        user = {
            "id" : row[0],
            "username" : row[1],
            "email" : row[2],
            "role" : row[3],
            "created_at" : row[4]
        }
        users.append(user)

    return jsonify({
        "message" : "取得所有會員資料成功",
        "members" : users
    }),200

# 查詢單一會員API /member/id GET (僅限admin或本人)
@app.route('/member/<int:id>', methods=['GET'])
def member_get_one(id):
    # 身分驗證 確認auth_token是否合法
    login_user = check_auth_token()

    if login_user is None:
        return jsonify({"error" : "請先登入會員"}), 401

    # 權限控管
    if login_user["role"] != "admin" and login_user["id"] != id:
        return jsonify({"error" : "沒有查詢其他會員的權限"})

    conn = sqlite3.connect('member.db')
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, role,  created_at FROM users WHERE id = ?", (id,))
    row = cursor.fetchone()
    conn.close()

    # 判斷會員是否存在
    if row is None:
        return jsonify({"error" : "查無此會員"}), 404
    
    user = {
        "id" : row[0],
        "username" : row[1],
        "email" : row[2],
        "role" : row[3],
        "created_at" : row[4]
    }

    return jsonify({
            "message" : "取得查詢會員資料成功",
            "members" : user
        }),200


# 修改會員基本資料API /member/id PATCH（僅限admin或本人、只允許更新email）
@app.route('/member/<int:id>', methods=['PATCH'])
def member_upadte(id):
    # 身分驗證 確認auth_token是否合法
    login_user = check_auth_token()

    if login_user is None:
        return jsonify({"error" : "請先登入會員"}), 401

    # 權限控管
    if login_user["role"] != "admin" and login_user["id"] != id:
        return jsonify({"error" : "沒有修改其他會員資料的權限"})
    
    # 從前端接收資料(JSON)
    try:
        data = request.get_json()
        if data is None:
            raise ValueError
    except Exception:
        return jsonify({"error": "請傳送JSON格式的資料"}), 400

    # 取得email
    email = data.get("email")

    # 資料驗證
    if email is not None and not isinstance(email, str):
        return jsonify({"error": "email必須為文字格式"}), 400

    conn = sqlite3.connect('member.db')
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET email = ? WHERE id = ?", (email, id))
    # 如果id亂打，只要是整數，上面SQL語法還是會執行，所以需要有以下判斷

    # 判斷是否有更新會員資料，用rowcount，這會偵測資料庫有哪幾筆被新增修改刪除
    if cursor.rowcount == 0:
        conn.close()
        return jsonify({
            "error" : "查無此會員"
        }), 404

    conn.commit()
    conn.close()

    return jsonify({
        "message" : "會員更新成功",
        "id" : id,
        "email" : email
    }), 200

# 修改會員密碼API /member/id/password PATCH（僅限本人）
@app.route('/member/<int:id>/password', methods=['PATCH'])
def member_upadte_password(id):
    # 身分驗證 確認auth_token是否合法
    login_user = check_auth_token()

    if login_user is None:
        return jsonify({"error" : "請先登入會員"}), 401

    # 權限控管
    if login_user["id"] != id:
        return jsonify({"error" : "沒有修改其他會員密碼的權限"})
    
    # 從前端接收資料(JSON)
    try:
        data = request.get_json()
        if data is None:
            raise ValueError
    except Exception:
        return jsonify({"error": "請傳送JSON格式的資料"}), 400

    password = data.get("password")

    # 資料驗證
    if password is not None and not isinstance(password, str):
        return jsonify({"error": "password必須為文字格式"}), 400

    conn = sqlite3.connect('member.db')
    cursor = conn.cursor()
    hashed_password = generate_password_hash(password)
    # 更新密碼後重新登入
    cursor.execute("UPDATE users SET password = ?, auth_token = NULL WHERE id = ?", (hashed_password, id))

    if cursor.rowcount == 0:
        conn.close()
        return jsonify({
            "error" : "查無此會員"
        }), 404

    conn.commit()
    conn.close()

    return jsonify({
        "message" : "會員更新成功，請重新登入",
        "id" : id
    }), 200


# 修改會員等級API /member/id/role PATCH（僅限Admin）
@app.route('/member/<int:id>/role', methods=['PATCH'])
def member_upadte_role(id):
    # 身分驗證 確認auth_token是否合法
    login_user = check_auth_token()

    if login_user is None:
        return jsonify({"error" : "請先登入會員"}), 401

    # 權限控管，避免非admin等級的人修改
    if login_user["role"] != "admin":
        return jsonify({"error" : "沒有修改會員等級的權限"}), 403

    # 從前端接收資料(JSON)
    try:
        data = request.get_json()
        if data is None:
            raise ValueError
    except Exception:
        return jsonify({"error": "請傳送JSON格式的資料"}), 400

    role = data.get("role")

    # 資料驗證
    if role not in ("admin", "member"):
        return jsonify({"error": "role必須為admin或member"}), 400

    conn = sqlite3.connect('member.db')
    cursor = conn.cursor()

    cursor.execute("SELECT id, username, role FROM users WHERE id = ?", (id,))
    row = cursor.fetchone()

    if row is None:
        conn.close()
        return jsonify({"error" : "查無此會員"}), 404

    # 避免修改預設管理員
    if row[1] == "admin":
        conn.close()
        return jsonify({"error" : "不可以更改預設管理員的等級"}), 403

    # 避免其他同為admin階級的人，更改其他人的階級
    if login_user["id"] !=  1:
        conn.close()
        return jsonify({"error" : "不可以更改其他人的等級"})

    cursor.execute("UPDATE users SET role = ? WHERE id = ?", (role, row[0]))

    if cursor.rowcount == 0:
        conn.close()
        return jsonify({
            "error" : "查無此會員"
        }), 404

    conn.commit()
    conn.close()

    return jsonify({
        "message" : "會員等級更新成功",
        "id" : id
    }), 200


# 刪除會員API /member/id DELETE
@app.route('/member/<int:id>', methods=['DELETE'])
def member_delete(id):
    # 身分驗證 確認auth_token是否合法
    login_user = check_auth_token()

    if login_user is None:
        return jsonify({"error" : "請先登入會員"}), 401

    # 權限控管
    if login_user["role"] != "admin" and login_user["id"] != id:
        return jsonify({"error" : "沒有刪除其他會員的權限"}), 403
    
    conn = sqlite3.connect('member.db')
    cursor = conn.cursor()

    # 避免admin被刪除
    cursor.execute("SELECT username, role FROM users WHERE id = ?", (id,))
    row = cursor.fetchone()

    if row is None:
        return jsonify({"error" : "查無此會員"}), 404

    # 避免預設管理員刪除自己
    if row[0] == "admin":
        return jsonify({"error" : "不可以刪除預設管理員"}), 403

    # 禁止刪除其他具有admin等級的會員
    if row[1] == "admin" and login_user["id"] != id:
        return jsonify({"error" : "不可以刪除預設管理員"}), 403

    cursor.execute("DELETE FROM users WHERE id = ?", (id,))

    if cursor.rowcount == 0:
        conn.close()
        return jsonify({
            "error" : "查無此會員"
        }), 404

    conn.commit()
    conn.close()

    return jsonify({
        "message" : "會員刪除成功",
        "id" : id
    }), 200


init_db()
if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True, port = 4003)