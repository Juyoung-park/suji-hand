# suji-hand

고려수지침 혈자리 찾기. 빌드가 필요 없는 정적 사이트입니다.

- `index.html`: 화면
- `data.js`: 혈자리 데이터 (증상별 치료 혈자리, 수지침 14기맥, 체침 WHO 변환)
- `palm.jpg`, `back.jpg`: 원본 도면 (손바닥, 손등)
- `login.html`, `admin.html`, `notice.html`: 로그인과 가입 신청, 관리자 화면, 공지
- `functions/_middleware.js`: 회원 확인, 접근 제한, 자료 저장 (Cloudflare Pages Functions)

Cloudflare Pages 설정에 D1 데이터베이스 `DB`와 비밀 값 `SETUP_CODE`(12자 이상)가 있어야 회원 기능이 켜집니다. 비밀 값은 저장소에 넣지 않습니다.
- `install.html`, `manifest.webmanifest`, `sw.js`, `icon-*.png`: 폰에 앱으로 설치하는 기능 (회원 자료는 기기에 저장하지 않음)
