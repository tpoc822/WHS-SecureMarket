"""
Tiny Second-hand Shopping Platform - Secure Version
WHS4 Secure Coding Assignment

보안 적용 사항 요약:
- 비밀번호: werkzeug scrypt 해시 (평문 저장 제거)
- SECRET_KEY: 환경변수 또는 secrets 랜덤 생성 (하드코딩 제거)
- CSRF: Flask-WTF CSRFProtect 전역 적용
- XSS: Jinja2 autoescape + CSP 헤더
- 세션: HttpOnly, SameSite=Lax, 30분 만료
- 로그인: 실패 5회 시 5분 계정 잠금 (brute-force 방어)
- IDOR: 상품 수정/삭제 시 소유자 검증
- 송금: BEGIN IMMEDIATE 트랜잭션 + 조건부 UPDATE (race condition 방어)
- 소켓: 세션 인증 필수, 메시지 길이/속도 제한
- 신고: 중복 신고 방지, 임계치 도달 시 자동 차단/휴면
- 에러: 스택트레이스 미노출, 일반화된 에러 메시지
- 입력 검증: username/password 정책, 가격 범위, 길이 제한
"""
import os
import re
import time
import uuid
import sqlite3
import secrets
import logging
from datetime import timedelta
from functools import wraps

from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, g, abort)
from flask_wtf.csrf import CSRFProtect
from flask_socketio import SocketIO, emit, join_room
from werkzeug.security import generate_password_hash, check_password_hash

# ---------------------------------------------------------------- 앱 설정
app = Flask(__name__)
# [보안] SECRET_KEY 하드코딩 제거: 환경변수 우선, 없으면 실행 시 랜덤 생성
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
# [보안] 세션 쿠키 보호
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)
# 운영(HTTPS) 환경에서는 아래 주석 해제
# app.config['SESSION_COOKIE_SECURE'] = True

DATABASE = os.environ.get('DATABASE_PATH', 'market.db')

csrf = CSRFProtect(app)
socketio = SocketIO(app)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger('secure-market')

# 정책 상수
USERNAME_RE = re.compile(r'^[a-zA-Z0-9_]{4,20}$')
PASSWORD_MIN = 8
MAX_LOGIN_FAIL = 5
LOCK_SECONDS = 300           # 로그인 실패 잠금 5분
PRODUCT_REPORT_BLOCK = 3     # 상품 신고 3회 → 차단
USER_REPORT_DORMANT = 5      # 유저 신고 5회 → 휴면
MAX_MSG_LEN = 500
MSG_RATE_LIMIT = 5           # 초당 최대 메시지 수
INITIAL_BALANCE = 100000     # 가입 시 지급 포인트

# 소켓 메시지 속도 제한용 (in-memory)
_msg_timestamps = {}

# ---------------------------------------------------------------- DB
def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
    return db


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        db = get_db()
        db.executescript("""
        CREATE TABLE IF NOT EXISTS user (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            bio TEXT DEFAULT '',
            balance INTEGER NOT NULL DEFAULT 0,
            is_admin INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'active',   -- active | dormant
            failed_logins INTEGER NOT NULL DEFAULT 0,
            locked_until REAL NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS product (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            price INTEGER NOT NULL,
            seller_id TEXT NOT NULL REFERENCES user(id),
            status TEXT NOT NULL DEFAULT 'active',   -- active | blocked
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS report (
            id TEXT PRIMARY KEY,
            reporter_id TEXT NOT NULL REFERENCES user(id),
            target_type TEXT NOT NULL,               -- user | product
            target_id TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(reporter_id, target_type, target_id)
        );
        CREATE TABLE IF NOT EXISTS transfer (
            id TEXT PRIMARY KEY,
            sender_id TEXT NOT NULL REFERENCES user(id),
            receiver_id TEXT NOT NULL REFERENCES user(id),
            amount INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS message (
            id TEXT PRIMARY KEY,
            room TEXT NOT NULL,                      -- 'global' 또는 1:1 room id
            sender_id TEXT NOT NULL REFERENCES user(id),
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)
        # 관리자 계정 자동 생성 (환경변수로 비밀번호 지정 가능)
        cur = db.execute("SELECT 1 FROM user WHERE username = 'admin'")
        if cur.fetchone() is None:
            admin_pw = os.environ.get('ADMIN_PASSWORD', 'admin1234!')
            db.execute(
                "INSERT INTO user (id, username, password_hash, balance, is_admin)"
                " VALUES (?, 'admin', ?, ?, 1)",
                (str(uuid.uuid4()), generate_password_hash(admin_pw), INITIAL_BALANCE))
            logger.info("admin account created")
        db.commit()


# ---------------------------------------------------------------- 헬퍼
def current_user():
    if 'user_id' not in session:
        return None
    db = get_db()
    return db.execute("SELECT * FROM user WHERE id = ?",
                      (session['user_id'],)).fetchone()


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None:
            flash('로그인이 필요합니다.')
            return redirect(url_for('login'))
        if user['status'] != 'active':
            session.clear()
            flash('휴면 계정입니다. 관리자에게 문의하세요.')
            return redirect(url_for('login'))
        g.user = user
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    @wraps(f)
    @login_required
    def wrapper(*args, **kwargs):
        # [보안] 서버 측 권한 검증 (URL 은닉에 의존하지 않음)
        if not g.user['is_admin']:
            abort(403)
        return f(*args, **kwargs)
    return wrapper


def valid_price(raw):
    """가격 입력 검증: 정수, 0 < price <= 1억"""
    try:
        p = int(raw)
    except (TypeError, ValueError):
        return None
    if 0 < p <= 100_000_000:
        return p
    return None


# [보안] 공통 보안 헤더
@app.after_request
def set_security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; "
        "style-src 'self' 'unsafe-inline'")
    return resp


# [보안] 에러 핸들러: 내부 정보 미노출
@app.errorhandler(403)
def forbidden(e):
    return render_template('error.html', message='접근 권한이 없습니다.'), 403


@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', message='페이지를 찾을 수 없습니다.'), 404


@app.errorhandler(500)
def internal_error(e):
    logger.exception("internal error")
    return render_template('error.html', message='일시적인 오류가 발생했습니다.'), 500


# ---------------------------------------------------------------- 기본/인증
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        password2 = request.form.get('password2', '')

        # [보안] 입력값 서버측 검증
        if not USERNAME_RE.match(username):
            flash('아이디는 영문/숫자/밑줄 4~20자여야 합니다.')
            return redirect(url_for('register'))
        if len(password) < PASSWORD_MIN or \
                not re.search(r'[A-Za-z]', password) or \
                not re.search(r'\d', password):
            flash('비밀번호는 8자 이상, 영문과 숫자를 포함해야 합니다.')
            return redirect(url_for('register'))
        if password != password2:
            flash('비밀번호 확인이 일치하지 않습니다.')
            return redirect(url_for('register'))

        db = get_db()
        try:
            db.execute(
                "INSERT INTO user (id, username, password_hash, balance)"
                " VALUES (?, ?, ?, ?)",
                (str(uuid.uuid4()), username,
                 generate_password_hash(password),  # [보안] 해시 저장
                 INITIAL_BALANCE))
            db.commit()
        except sqlite3.IntegrityError:
            # UNIQUE 제약으로 중복 방지 (TOCTOU 제거)
            flash('이미 존재하는 사용자명입니다.')
            return redirect(url_for('register'))
        flash('회원가입 완료. 로그인 해주세요.')
        return redirect(url_for('login'))
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        db = get_db()
        user = db.execute("SELECT * FROM user WHERE username = ?",
                          (username,)).fetchone()

        # [보안] 계정 잠금 확인 (brute-force 방어)
        now = time.time()
        if user and user['locked_until'] > now:
            flash('로그인 시도 초과로 계정이 잠겼습니다. 잠시 후 다시 시도하세요.')
            return redirect(url_for('login'))

        if user and check_password_hash(user['password_hash'], password):
            if user['status'] != 'active':
                flash('휴면 계정입니다. 관리자에게 문의하세요.')
                return redirect(url_for('login'))
            # 성공: 실패 카운터 초기화 + 세션 고정 방어
            db.execute("UPDATE user SET failed_logins = 0, locked_until = 0"
                       " WHERE id = ?", (user['id'],))
            db.commit()
            session.clear()          # [보안] session fixation 방어
            session.permanent = True
            session['user_id'] = user['id']
            flash('로그인 성공!')
            return redirect(url_for('dashboard'))

        # 실패 처리
        if user:
            fails = user['failed_logins'] + 1
            locked = now + LOCK_SECONDS if fails >= MAX_LOGIN_FAIL else 0
            db.execute("UPDATE user SET failed_logins = ?, locked_until = ?"
                       " WHERE id = ?", (fails % MAX_LOGIN_FAIL if locked else fails,
                                         locked, user['id']))
            db.commit()
        # [보안] 아이디/비밀번호 어느 쪽이 틀렸는지 노출하지 않음
        flash('아이디 또는 비밀번호가 올바르지 않습니다.')
        return redirect(url_for('login'))
    return render_template('login.html')


@app.route('/logout', methods=['POST'])   # [보안] 상태변경은 POST (CSRF 보호)
@login_required
def logout():
    session.clear()
    flash('로그아웃되었습니다.')
    return redirect(url_for('index'))


# ---------------------------------------------------------------- 대시보드/검색
@app.route('/dashboard')
@login_required
def dashboard():
    db = get_db()
    q = request.args.get('q', '').strip()
    if q:
        # [보안] 파라미터 바인딩 + LIKE 와일드카드 이스케이프
        like = '%' + q.replace('\\', '\\\\').replace('%', r'\%').replace('_', r'\_') + '%'
        products = db.execute(
            "SELECT p.*, u.username AS seller_name FROM product p"
            " JOIN user u ON p.seller_id = u.id"
            " WHERE p.status = 'active' AND (p.title LIKE ? ESCAPE '\\'"
            " OR p.description LIKE ? ESCAPE '\\')"
            " ORDER BY p.created_at DESC", (like, like)).fetchall()
    else:
        products = db.execute(
            "SELECT p.*, u.username AS seller_name FROM product p"
            " JOIN user u ON p.seller_id = u.id"
            " WHERE p.status = 'active' ORDER BY p.created_at DESC").fetchall()
    return render_template('dashboard.html', products=products,
                           user=g.user, q=q)


@app.route('/users')
@login_required
def user_list():
    """사용자 조회 기능"""
    db = get_db()
    q = request.args.get('q', '').strip()
    if q:
        like = '%' + q.replace('\\', '\\\\').replace('%', r'\%').replace('_', r'\_') + '%'
        users = db.execute(
            "SELECT id, username, bio, status FROM user"
            " WHERE username LIKE ? ESCAPE '\\' ORDER BY username",
            (like,)).fetchall()
    else:
        users = db.execute(
            "SELECT id, username, bio, status FROM user ORDER BY username"
        ).fetchall()
    return render_template('users.html', users=users, user=g.user, q=q)


@app.route('/user/<user_id>')
@login_required
def user_detail(user_id):
    db = get_db()
    target = db.execute(
        "SELECT id, username, bio, status FROM user WHERE id = ?",
        (user_id,)).fetchone()
    if not target:
        abort(404)
    products = db.execute(
        "SELECT * FROM product WHERE seller_id = ? AND status = 'active'"
        " ORDER BY created_at DESC", (user_id,)).fetchall()
    return render_template('user_detail.html', target=target,
                           products=products, user=g.user)


# ---------------------------------------------------------------- 프로필
@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    db = get_db()
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'bio':
            bio = request.form.get('bio', '')[:500]   # 길이 제한
            db.execute("UPDATE user SET bio = ? WHERE id = ?",
                       (bio, g.user['id']))
            db.commit()
            flash('소개글이 업데이트되었습니다.')
        elif action == 'password':
            cur_pw = request.form.get('current_password', '')
            new_pw = request.form.get('new_password', '')
            # [보안] 비밀번호 변경 시 현재 비밀번호 재확인
            if not check_password_hash(g.user['password_hash'], cur_pw):
                flash('현재 비밀번호가 올바르지 않습니다.')
                return redirect(url_for('profile'))
            if len(new_pw) < PASSWORD_MIN or \
                    not re.search(r'[A-Za-z]', new_pw) or \
                    not re.search(r'\d', new_pw):
                flash('비밀번호는 8자 이상, 영문과 숫자를 포함해야 합니다.')
                return redirect(url_for('profile'))
            db.execute("UPDATE user SET password_hash = ? WHERE id = ?",
                       (generate_password_hash(new_pw), g.user['id']))
            db.commit()
            flash('비밀번호가 변경되었습니다.')
        return redirect(url_for('profile'))
    transfers = get_db().execute(
        "SELECT t.*, s.username AS sender_name, r.username AS receiver_name"
        " FROM transfer t JOIN user s ON t.sender_id = s.id"
        " JOIN user r ON t.receiver_id = r.id"
        " WHERE t.sender_id = ? OR t.receiver_id = ?"
        " ORDER BY t.created_at DESC LIMIT 20",
        (g.user['id'], g.user['id'])).fetchall()
    my_products = db.execute(
        "SELECT * FROM product WHERE seller_id = ? ORDER BY created_at DESC",
        (g.user['id'],)).fetchall()
    return render_template('profile.html', user=g.user,
                           transfers=transfers, my_products=my_products)


# ---------------------------------------------------------------- 상품
@app.route('/product/new', methods=['GET', 'POST'])
@login_required
def new_product():
    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        description = request.form.get('description', '').strip()
        price = valid_price(request.form.get('price'))
        # [보안] 서버측 검증 (필수값, 길이, 가격 범위)
        if not (1 <= len(title) <= 100) or not (1 <= len(description) <= 2000):
            flash('상품명(1~100자)과 설명(1~2000자)을 확인해주세요.')
            return redirect(url_for('new_product'))
        if price is None:
            flash('가격은 1 ~ 100,000,000 사이의 정수여야 합니다.')
            return redirect(url_for('new_product'))
        db = get_db()
        db.execute(
            "INSERT INTO product (id, title, description, price, seller_id)"
            " VALUES (?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), title, description, price, g.user['id']))
        db.commit()
        flash('상품이 등록되었습니다.')
        return redirect(url_for('dashboard'))
    return render_template('new_product.html', user=g.user)


@app.route('/product/<product_id>')
@login_required
def view_product(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM product WHERE id = ?",
                         (product_id,)).fetchone()
    if not product:
        abort(404)
    # 차단된 상품은 판매자/관리자만 열람
    if product['status'] != 'active' and \
            not (g.user['is_admin'] or product['seller_id'] == g.user['id']):
        abort(404)
    seller = db.execute("SELECT id, username, bio FROM user WHERE id = ?",
                        (product['seller_id'],)).fetchone()
    return render_template('view_product.html', product=product,
                           seller=seller, user=g.user)


@app.route('/product/<product_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_product(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM product WHERE id = ?",
                         (product_id,)).fetchone()
    if not product:
        abort(404)
    # [보안] IDOR 방어: 소유자 또는 관리자만 수정 가능
    if product['seller_id'] != g.user['id'] and not g.user['is_admin']:
        abort(403)
    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        description = request.form.get('description', '').strip()
        price = valid_price(request.form.get('price'))
        if not (1 <= len(title) <= 100) or not (1 <= len(description) <= 2000) \
                or price is None:
            flash('입력값을 확인해주세요.')
            return redirect(url_for('edit_product', product_id=product_id))
        db.execute("UPDATE product SET title = ?, description = ?, price = ?"
                   " WHERE id = ?", (title, description, price, product_id))
        db.commit()
        flash('상품이 수정되었습니다.')
        return redirect(url_for('view_product', product_id=product_id))
    return render_template('edit_product.html', product=product, user=g.user)


@app.route('/product/<product_id>/delete', methods=['POST'])
@login_required
def delete_product(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM product WHERE id = ?",
                         (product_id,)).fetchone()
    if not product:
        abort(404)
    # [보안] IDOR 방어
    if product['seller_id'] != g.user['id'] and not g.user['is_admin']:
        abort(403)
    db.execute("DELETE FROM report WHERE target_type='product' AND target_id=?",
               (product_id,))
    db.execute("DELETE FROM product WHERE id = ?", (product_id,))
    db.commit()
    flash('상품이 삭제되었습니다.')
    return redirect(url_for('dashboard'))


# ---------------------------------------------------------------- 신고
@app.route('/report', methods=['GET', 'POST'])
@login_required
def report():
    db = get_db()
    if request.method == 'POST':
        target_type = request.form.get('target_type', '')
        target_id = request.form.get('target_id', '').strip()
        reason = request.form.get('reason', '').strip()

        # [보안] 신고 대상/사유 검증
        if target_type not in ('user', 'product'):
            flash('잘못된 신고 유형입니다.')
            return redirect(url_for('report'))
        if not (5 <= len(reason) <= 500):
            flash('신고 사유는 5~500자로 작성해주세요.')
            return redirect(url_for('report'))
        table = 'user' if target_type == 'user' else 'product'
        target = db.execute(f"SELECT id FROM {table} WHERE id = ?",
                            (target_id,)).fetchone()
        if not target:
            flash('존재하지 않는 대상입니다.')
            return redirect(url_for('report'))
        if target_type == 'user' and target_id == g.user['id']:
            flash('자기 자신은 신고할 수 없습니다.')
            return redirect(url_for('report'))

        try:
            db.execute(
                "INSERT INTO report (id, reporter_id, target_type, target_id,"
                " reason) VALUES (?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), g.user['id'], target_type, target_id, reason))
            db.commit()
        except sqlite3.IntegrityError:
            # [보안] UNIQUE 제약으로 동일 대상 반복 신고(신고 남용) 방지
            flash('이미 신고한 대상입니다.')
            return redirect(url_for('report'))

        # 임계치 도달 시 자동 조치 (신고자 수 기준)
        cnt = db.execute(
            "SELECT COUNT(DISTINCT reporter_id) AS c FROM report"
            " WHERE target_type = ? AND target_id = ?",
            (target_type, target_id)).fetchone()['c']
        if target_type == 'product' and cnt >= PRODUCT_REPORT_BLOCK:
            db.execute("UPDATE product SET status = 'blocked' WHERE id = ?",
                       (target_id,))
            db.commit()
        elif target_type == 'user' and cnt >= USER_REPORT_DORMANT:
            db.execute("UPDATE user SET status = 'dormant'"
                       " WHERE id = ? AND is_admin = 0", (target_id,))
            db.commit()
        flash('신고가 접수되었습니다.')
        return redirect(url_for('dashboard'))

    target_type = request.args.get('type', '')
    target_id = request.args.get('id', '')
    return render_template('report.html', user=g.user,
                           target_type=target_type, target_id=target_id)


# ---------------------------------------------------------------- 송금
@app.route('/transfer', methods=['GET', 'POST'])
@login_required
def transfer():
    db = get_db()
    if request.method == 'POST':
        receiver_name = request.form.get('receiver', '').strip()
        amount = valid_price(request.form.get('amount'))
        if amount is None:
            flash('금액은 1 이상의 정수여야 합니다.')
            return redirect(url_for('transfer'))
        receiver = db.execute(
            "SELECT * FROM user WHERE username = ? AND status = 'active'",
            (receiver_name,)).fetchone()
        if not receiver:
            flash('받는 사용자를 찾을 수 없습니다.')
            return redirect(url_for('transfer'))
        if receiver['id'] == g.user['id']:
            flash('자기 자신에게는 송금할 수 없습니다.')
            return redirect(url_for('transfer'))

        # [보안] race condition 방어:
        # BEGIN IMMEDIATE로 쓰기 잠금 + 잔액 조건부 UPDATE (원자적 검증/차감)
        try:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute(
                "UPDATE user SET balance = balance - ?"
                " WHERE id = ? AND balance >= ?",
                (amount, g.user['id'], amount))
            if cur.rowcount != 1:
                db.execute("ROLLBACK")
                flash('잔액이 부족합니다.')
                return redirect(url_for('transfer'))
            db.execute("UPDATE user SET balance = balance + ? WHERE id = ?",
                       (amount, receiver['id']))
            db.execute(
                "INSERT INTO transfer (id, sender_id, receiver_id, amount)"
                " VALUES (?, ?, ?, ?)",
                (str(uuid.uuid4()), g.user['id'], receiver['id'], amount))
            db.execute("COMMIT")
        except sqlite3.Error:
            db.execute("ROLLBACK")
            logger.exception("transfer failed")
            flash('송금 처리 중 오류가 발생했습니다.')
            return redirect(url_for('transfer'))
        flash(f'{receiver_name}님에게 {amount:,}P를 송금했습니다.')
        return redirect(url_for('profile'))
    return render_template('transfer.html', user=g.user)


# ---------------------------------------------------------------- 관리자
@app.route('/admin')
@admin_required
def admin():
    db = get_db()
    users = db.execute(
        "SELECT id, username, balance, status, is_admin, created_at"
        " FROM user ORDER BY created_at DESC").fetchall()
    products = db.execute(
        "SELECT p.*, u.username AS seller_name FROM product p"
        " JOIN user u ON p.seller_id = u.id"
        " ORDER BY p.created_at DESC").fetchall()
    reports = db.execute(
        "SELECT r.*, u.username AS reporter_name FROM report r"
        " JOIN user u ON r.reporter_id = u.id"
        " ORDER BY r.created_at DESC").fetchall()
    return render_template('admin.html', user=g.user, users=users,
                           products=products, reports=reports)


@app.route('/admin/user/<user_id>/status', methods=['POST'])
@admin_required
def admin_user_status(user_id):
    new_status = request.form.get('status')
    if new_status not in ('active', 'dormant'):
        abort(400)
    db = get_db()
    db.execute("UPDATE user SET status = ? WHERE id = ? AND is_admin = 0",
               (new_status, user_id))
    db.commit()
    flash('사용자 상태가 변경되었습니다.')
    return redirect(url_for('admin'))


@app.route('/admin/product/<product_id>/status', methods=['POST'])
@admin_required
def admin_product_status(product_id):
    new_status = request.form.get('status')
    if new_status not in ('active', 'blocked'):
        abort(400)
    db = get_db()
    db.execute("UPDATE product SET status = ? WHERE id = ?",
               (new_status, product_id))
    db.commit()
    flash('상품 상태가 변경되었습니다.')
    return redirect(url_for('admin'))


# ---------------------------------------------------------------- 채팅
@app.route('/chat/<user_id>')
@login_required
def private_chat(user_id):
    """1:1 채팅 페이지"""
    db = get_db()
    other = db.execute(
        "SELECT id, username FROM user WHERE id = ? AND status = 'active'",
        (user_id,)).fetchone()
    if not other or other['id'] == g.user['id']:
        abort(404)
    # room id: 두 유저 id 정렬 결합 → 제3자 예측 불가하도록 uuid 기반 id 사용
    room = 'dm-' + '-'.join(sorted([g.user['id'], other['id']]))
    history = db.execute(
        "SELECT m.*, u.username AS sender_name FROM message m"
        " JOIN user u ON m.sender_id = u.id"
        " WHERE m.room = ? ORDER BY m.created_at ASC LIMIT 100",
        (room,)).fetchall()
    return render_template('chat.html', user=g.user, other=other,
                           room=room, history=history)


def _socket_user():
    """[보안] 소켓 이벤트마다 세션 기반 인증 확인"""
    uid = session.get('user_id')
    if not uid:
        return None
    db = get_db()
    user = db.execute(
        "SELECT * FROM user WHERE id = ? AND status = 'active'",
        (uid,)).fetchone()
    return user


def _rate_limited(uid):
    """[보안] 초당 메시지 수 제한 (스팸 방지)"""
    now = time.time()
    stamps = [t for t in _msg_timestamps.get(uid, []) if now - t < 1.0]
    if len(stamps) >= MSG_RATE_LIMIT:
        _msg_timestamps[uid] = stamps
        return True
    stamps.append(now)
    _msg_timestamps[uid] = stamps
    return False


@socketio.on('connect')
def on_connect():
    # [보안] 미인증 소켓 연결 거부
    if _socket_user() is None:
        return False


@socketio.on('join')
def on_join(data):
    user = _socket_user()
    if user is None:
        return
    room = str(data.get('room', ''))
    # [보안] 자신이 속한 방(global 또는 자기 id가 포함된 dm)만 참여 가능
    if room == 'global' or (room.startswith('dm-') and user['id'] in room):
        join_room(room)


@socketio.on('send_message')
def handle_send_message(data):
    user = _socket_user()
    if user is None:
        return                                    # [보안] 인증 검증
    if _rate_limited(user['id']):
        emit('error_message', {'error': '메시지를 너무 빠르게 보내고 있습니다.'})
        return
    room = str(data.get('room', 'global'))
    content = str(data.get('message', '')).strip()
    # [보안] 서버측 메시지 검증 (빈 값/길이 제한), 발신자 정보는 서버가 결정
    if not content or len(content) > MAX_MSG_LEN:
        return
    if not (room == 'global' or (room.startswith('dm-') and user['id'] in room)):
        return                                    # [보안] 방 접근 통제
    db = get_db()
    msg_id = str(uuid.uuid4())
    db.execute("INSERT INTO message (id, room, sender_id, content)"
               " VALUES (?, ?, ?, ?)", (msg_id, room, user['id'], content))
    db.commit()
    # 클라이언트가 보낸 username을 신뢰하지 않고 서버 세션 기준으로 전송
    emit('receive_message',
         {'message_id': msg_id, 'username': user['username'],
          'message': content, 'room': room},
         to=room)


# ---------------------------------------------------------------- main
if __name__ == '__main__':
    init_db()
    # [보안] debug=True 제거 (Werkzeug 디버거 RCE + 정보 노출 방지)
    socketio.run(app, host='0.0.0.0', port=5000, debug=False,
                 allow_unsafe_werkzeug=True)
