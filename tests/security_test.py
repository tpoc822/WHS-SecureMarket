"""
보안 회귀 테스트 스크립트
사전 조건: 새 DB(market.db 삭제) 상태에서 `python app.py` 실행 중일 것
사용법: python tests/security_test.py
"""
import re
import sys
import sqlite3
import requests

BASE = 'http://127.0.0.1:5000'
DB = 'market.db'
results = []


def check(name, ok):
    results.append((name, ok))
    print(('PASS' if ok else 'FAIL'), '-', name)


def csrf(sess, path):
    r = sess.get(BASE + path)
    m = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    return m.group(1) if m else ''


def mkuser(name, pw='abcd1234'):
    sx = requests.Session()
    sx.post(BASE + '/register', data={'csrf_token': csrf(sx, '/register'),
            'username': name, 'password': pw, 'password2': pw})
    sx.post(BASE + '/login', data={'csrf_token': csrf(sx, '/login'),
            'username': name, 'password': pw})
    return sx


def main():
    db = sqlite3.connect(DB)

    # 1. CSRF
    r = requests.post(BASE + '/register',
                      data={'username': 'x', 'password': 'abcd1234',
                            'password2': 'abcd1234'})
    check('CSRF 토큰 없는 POST 거부(400)', r.status_code == 400)

    # 2. 비밀번호 정책 + 해시
    s = requests.Session()
    r = s.post(BASE + '/register', data={'csrf_token': csrf(s, '/register'),
               'username': 'tester1', 'password': '123', 'password2': '123'},
               allow_redirects=True)
    check('약한 비밀번호 거부', '비밀번호는 8자' in r.text)
    s = mkuser('tester1')
    pw = db.execute("SELECT password_hash FROM user WHERE username='tester1'"
                    ).fetchone()[0]
    check('비밀번호 scrypt/pbkdf2 해시 저장',
          pw.startswith(('scrypt', 'pbkdf2')))

    # 3. XSS
    s.post(BASE + '/product/new', data={'csrf_token': csrf(s, '/product/new'),
           'title': '테스트 노트북', 'description': '<script>alert(1)</script>',
           'price': '500000'})
    pid = db.execute("SELECT id FROM product LIMIT 1").fetchone()[0]
    detail = s.get(BASE + f'/product/{pid}').text
    check('Stored XSS 이스케이프',
          '&lt;script&gt;' in detail and '<script>alert' not in detail)

    # 4. 입력 검증
    r = s.post(BASE + '/product/new', data={'csrf_token': csrf(s, '/product/new'),
               'title': 'x', 'description': 'y', 'price': '-500'},
               allow_redirects=True)
    check('음수 가격 거부', '가격은' in r.text)

    # 5. IDOR
    s2 = mkuser('tester2')
    check('타인 상품 수정 접근 403',
          s2.get(BASE + f'/product/{pid}/edit').status_code == 403)

    # 6. 송금
    r = s2.post(BASE + '/transfer', data={'csrf_token': csrf(s2, '/transfer'),
                'receiver': 'tester1', 'amount': '200000'},
                allow_redirects=True)
    check('잔액 초과 송금 거부', '잔액이 부족' in r.text)
    s2.post(BASE + '/transfer', data={'csrf_token': csrf(s2, '/transfer'),
            'receiver': 'tester1', 'amount': '30000'})
    b = dict(db.execute("SELECT username, balance FROM user"
                        " WHERE username LIKE 'tester%'").fetchall())
    check('송금 후 잔액 정확성',
          b.get('tester1') == 130000 and b.get('tester2') == 70000)

    # 7. 계정 잠금
    s3 = requests.Session()
    for _ in range(5):
        s3.post(BASE + '/login', data={'csrf_token': csrf(s3, '/login'),
                'username': 'tester1', 'password': 'wrong999'})
    r = s3.post(BASE + '/login', data={'csrf_token': csrf(s3, '/login'),
                'username': 'tester1', 'password': 'abcd1234'},
                allow_redirects=True)
    check('로그인 5회 실패 후 계정 잠금', '잠겼습니다' in r.text)

    # 8. 권한
    check('일반 유저 /admin 접근 403',
          s2.get(BASE + '/admin').status_code == 403)

    # 9. 보안 헤더
    h = s2.get(BASE + '/dashboard').headers
    check('보안 헤더(XFO/CSP/nosniff)',
          h.get('X-Frame-Options') == 'DENY'
          and 'Content-Security-Policy' in h
          and h.get('X-Content-Type-Options') == 'nosniff')

    # 10. 신고 자동 차단 + 중복 방지
    for i in range(3):
        sx = mkuser(f'rep{i}')
        sx.post(BASE + '/report', data={'csrf_token': csrf(sx, '/report'),
                'target_type': 'product', 'target_id': pid,
                'reason': '불량 상품입니다'})
    status = db.execute("SELECT status FROM product WHERE id = ?",
                        (pid,)).fetchone()[0]
    check('3인 신고 시 상품 자동 차단', status == 'blocked')
    sx = requests.Session()
    sx.post(BASE + '/login', data={'csrf_token': csrf(sx, '/login'),
            'username': 'rep0', 'password': 'abcd1234'})
    r = sx.post(BASE + '/report', data={'csrf_token': csrf(sx, '/report'),
                'target_type': 'product', 'target_id': pid,
                'reason': '중복 신고 테스트'}, allow_redirects=True)
    check('중복 신고 방지', '이미 신고한' in r.text)

    # 11. SQLi / 와일드카드
    r = s2.get(BASE + "/dashboard", params={'q': "%' OR 1=1 --"})
    check('검색 SQLi 무력화', r.status_code == 200
          and '테스트 노트북' not in r.text)

    fails = sum(1 for _, ok in results if not ok)
    print(f'\n{len(results) - fails}/{len(results)} passed')
    sys.exit(1 if fails else 0)


if __name__ == '__main__':
    main()
