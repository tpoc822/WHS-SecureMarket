# Tiny Second-hand Shopping Platform (Secure Version)

WHS4 Secure Coding 과제 — 시큐어 코딩이 적용된 중고거래 플랫폼

## 주요 기능

- **유저 관리**: 회원가입 / 로그인 / 사용자 조회 / 마이페이지(소개글·비밀번호 변경)
- **상품 관리**: 상품 등록 / 조회 / 검색 / 상세 페이지 / 수정·삭제(소유자 검증)
- **유저 소통**: 실시간 전체 채팅 / 1:1 채팅 (Socket.IO)
- **악성 유저 필터링**: 신고 기능, 신고 누적 시 자동 차단(상품 3회) / 휴면(유저 5회), 관리자 수동 조치
- **송금**: 유저 간 포인트 송금 (원자적 트랜잭션)
- **관리자**: 전체 유저/상품/신고 관리 페이지

## 적용된 보안 요소 (요약)

| 항목 | 적용 내용 |
|---|---|
| 비밀번호 | scrypt 해시 저장, 8자+영문+숫자 정책, 변경 시 현재 비밀번호 재확인 |
| SECRET_KEY | 환경변수 주입 (미설정 시 랜덤 생성) |
| CSRF | Flask-WTF CSRFProtect 전역 적용 |
| XSS | Jinja2 autoescape + CSP 헤더 + 채팅 textContent 렌더링 |
| 세션 | HttpOnly, SameSite=Lax, 30분 만료, 로그인 시 세션 재발급 |
| Brute-force | 로그인 5회 실패 시 5분 계정 잠금 |
| IDOR | 상품 수정/삭제 시 소유자·관리자 검증 |
| 송금 | BEGIN IMMEDIATE + 조건부 UPDATE (race condition 방어) |
| 소켓 | 세션 인증 필수, 방 접근 통제, 길이 500자·초당 5회 제한 |
| SQL Injection | 전 쿼리 파라미터 바인딩, LIKE 와일드카드 이스케이프 |
| 에러 처리 | 스택트레이스 미노출, debug=False, 일반화된 에러 페이지 |

## 환경 설정

```bash
git clone https://github.com/tpoc822/WHS-SecureMarket.git
cd WHS-SecureMarket

# conda 사용 시
conda create -n secure_coding python=3.11 -y
conda activate secure_coding
pip install -r requirements.txt
```

## 실행 방법

```bash
# (선택) 환경변수 설정
export SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
export ADMIN_PASSWORD='원하는_관리자_비밀번호'

python app.py
# http://localhost:5000 접속
```

- 기본 관리자 계정: `admin` / `admin1234!` (ADMIN_PASSWORD 환경변수로 변경 권장)
- 가입 시 테스트용 100,000P가 지급됩니다.

### 외부 접속 테스트 (선택)

```bash
sudo snap install ngrok
ngrok http 5000
```
