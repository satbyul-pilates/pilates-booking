# 1:1 필라테스 예약 웹앱 (배포 준비본)

- **회원 로그인**: `이름 + 휴대폰 번호 뒷 4자리` (문자 인증비 0원)
- **보안 분리**: 회원 화면에서는 **본인 수강권(진행 중·대기 중) / 월별 달력 / 출석·노쇼 / 잔여 횟수**만 보이며, 결제 금액과 다른 회원 정보는 서버(Supabase RPC) 단계에서 아예 제외됨
- **강사 모드 (`샛별강사`)**: 관리자 PIN으로 보호

## 파일 구성
- `supabase/schema.sql`: Supabase SQL Editor에 그대로 붙여 넣어 실행할 DB 테이블·RLS·RPC 함수
- `manifest.webmanifest`: 아이폰/안드로이드 `홈 화면에 추가`용 PWA 설정

## 배포 순서
1. **Supabase** 무료 프로젝트 생성 → SQL Editor에서 `supabase/schema.sql` 실행
2. 프로젝트 URL과 `anon key` 복사
3. **GitHub** 저장소에 프론트엔드 코드 업로드
4. **Vercel**에 저장소 연결 → 무료 배포 (`https://원하는이름.vercel.app`)
5. **강사 기본 PIN**(`1234`)을 실제 비밀번호로 변경
