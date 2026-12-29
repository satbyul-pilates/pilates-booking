-- 필라테스 1:1 예약 웹앱 Supabase 전체 스키마 (읽기 + 쓰기 RPC 포함)
-- 샛별강사 전용 관리자(PIN) + 회원(이름 + 휴대폰 뒷 4자리) 로그인 분리 설계

create extension if not exists pgcrypto;

-- 1. 회원 테이블
create table if not exists public.members (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  phone_last4 text not null check (phone_last4 ~ '^[0-9]{4}$'),
  memo text not null default '',
  created_at timestamptz not null default now(),
  unique (name, phone_last4)
);

-- 2. 수강권(결제) 테이블: 결제 1건 = 개별 횟수권 1개
create table if not exists public.passes (
  id uuid primary key default gen_random_uuid(),
  member_id uuid not null references public.members(id) on delete cascade,
  total_sessions integer not null check (total_sessions > 0),
  amount integer not null default 0,
  method text not null default '카드' check (method in ('카드', '계좌이체', '현금')),
  paid_at date not null default current_date,
  expires_at date,
  extended_until date,
  pause_note text not null default '',
  memo text not null default '',
  photo text not null default '',
  created_at timestamptz not null default now()
);

-- 3. 예약 테이블 (09:00~21:00 정시 + 30분 추가 지원)
create table if not exists public.bookings (
  id uuid primary key default gen_random_uuid(),
  member_id uuid not null references public.members(id) on delete cascade,
  lesson_date date not null,
  lesson_time text not null check (lesson_time ~ '^[0-2][0-9]:[0-5][0-9]$'),
  duration_min integer not null default 50,
  status text not null default 'scheduled' check (status in ('scheduled', 'present', 'noshow')),
  memo text not null default '',
  created_at timestamptz not null default now(),
  unique (lesson_date, lesson_time)
);

-- 4. 앱 설정 테이블 (샵 이름, 강사 PIN 해시 등)
create table if not exists public.studio_settings (
  id integer primary key default 1 check (id = 1),
  shop_name text not null default '필라테스 샵',
  instructor_name text not null default '샛별강사',
  admin_pin_hash text not null default crypt('1234', gen_salt('bf')),
  updated_at timestamptz not null default now()
);

insert into public.studio_settings (id) values (1) on conflict (id) do nothing;

create index if not exists idx_bookings_date on public.bookings (lesson_date);
create index if not exists idx_bookings_member on public.bookings (member_id);
create index if not exists idx_passes_member on public.passes (member_id, paid_at);

-- RLS 활성화 (직접 테이블 접근 차단, 보안 RPC 함수로만 접근)
alter table public.members enable row level security;
alter table public.passes enable row level security;
alter table public.bookings enable row level security;
alter table public.studio_settings enable row level security;

-- ============================================================
-- 회원 전용 RPC: 이름 + 휴대폰 뒷 4자리로 본인 수강권/예약만 조회
-- (결제 금액 amount, 다른 회원 정보는 절대 반환하지 않음!)
-- ============================================================
create or replace function public.get_member_portal(
  p_name text,
  p_phone_last4 text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_member public.members;
  v_used integer;
  v_passes jsonb;
  v_bookings jsonb;
begin
  select * into v_member
  from public.members
  where trim(name) = trim(p_name)
    and phone_last4 = trim(p_phone_last4)
  limit 1;

  if v_member.id is null then
    return jsonb_build_object('ok', false, 'message', '등록된 회원 정보와 일치하지 않아요.');
  end if;

  select count(*) into v_used
  from public.bookings
  where member_id = v_member.id
    and status in ('present', 'noshow');

  select coalesce(jsonb_agg(
    jsonb_build_object(
      'id', p.id,
      'total_sessions', p.total_sessions,
      'paid_at', p.paid_at,
      'expires_at', p.expires_at,
      'extended_until', p.extended_until,
      'pause_note', p.pause_note,
      'memo', p.memo
    ) order by p.paid_at asc, p.created_at asc
  ), '[]'::jsonb)
  into v_passes
  from public.passes p
  where p.member_id = v_member.id;

  select coalesce(jsonb_agg(
    jsonb_build_object(
      'id', b.id,
      'lesson_date', b.lesson_date,
      'lesson_time', b.lesson_time,
      'duration_min', b.duration_min,
      'status', b.status,
      'memo', b.memo
    ) order by b.lesson_date asc, b.lesson_time asc
  ), '[]'::jsonb)
  into v_bookings
  from public.bookings b
  where b.member_id = v_member.id;

  return jsonb_build_object(
    'ok', true,
    'member', jsonb_build_object('id', v_member.id, 'name', v_member.name),
    'used_total', v_used,
    'passes', v_passes,
    'bookings', v_bookings
  );
end;
$$;

-- ============================================================
-- 관리자 PIN 검증 헬퍼
-- ============================================================
create or replace function public.verify_admin_pin(p_pin text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_hash text;
begin
  select admin_pin_hash into v_hash from public.studio_settings where id = 1;
  return v_hash is not null and v_hash = crypt(p_pin, v_hash);
end;
$$;

-- ============================================================
-- 관리자 전체 조회
-- ============================================================
create or replace function public.admin_load_all(p_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.verify_admin_pin(p_pin) then
    return jsonb_build_object('ok', false, 'message', '관리자 PIN 번호가 올바르지 않아요.');
  end if;

  return jsonb_build_object(
    'ok', true,
    'settings', (select jsonb_build_object('shop_name', shop_name, 'instructor_name', instructor_name) from public.studio_settings where id = 1),
    'members', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'phone_last4', phone_last4, 'memo', memo) order by name asc) from public.members), '[]'::jsonb),
    'passes', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'member_id', member_id, 'total_sessions', total_sessions, 'amount', amount, 'method', method, 'paid_at', paid_at, 'expires_at', expires_at, 'extended_until', extended_until, 'pause_note', pause_note, 'memo', memo, 'photo', photo) order by paid_at desc, created_at desc) from public.passes), '[]'::jsonb),
    'bookings', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'member_id', member_id, 'lesson_date', lesson_date, 'lesson_time', lesson_time, 'duration_min', duration_min, 'status', status, 'memo', memo) order by lesson_date asc, lesson_time asc) from public.bookings), '[]'::jsonb)
  );
end;
$$;

-- ============================================================
-- 관리자 쓰기 RPC: 회원 등록/수정
-- ============================================================
create or replace function public.admin_upsert_member(
  p_pin text,
  p_name text,
  p_phone_last4 text,
  p_memo text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row public.members;
begin
  if not public.verify_admin_pin(p_pin) then
    return jsonb_build_object('ok', false, 'message', 'PIN 오류');
  end if;

  insert into public.members (name, phone_last4, memo)
  values (trim(p_name), trim(p_phone_last4), coalesce(p_memo, ''))
  on conflict (name, phone_last4)
  do update set memo = excluded.memo
  returning * into v_row;

  return jsonb_build_object('ok', true, 'member', to_jsonb(v_row));
end;
$$;

-- ============================================================
-- 관리자 쓰기 RPC: 예약 등록/수정/출결
-- ============================================================
create or replace function public.admin_save_booking(
  p_pin text,
  p_member_id uuid,
  p_lesson_date date,
  p_lesson_time text,
  p_status text default 'scheduled',
  p_memo text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row public.bookings;
begin
  if not public.verify_admin_pin(p_pin) then
    return jsonb_build_object('ok', false, 'message', 'PIN 오류');
  end if;

  insert into public.bookings (member_id, lesson_date, lesson_time, status, memo)
  values (p_member_id, p_lesson_date, p_lesson_time, coalesce(p_status, 'scheduled'), coalesce(p_memo, ''))
  on conflict (lesson_date, lesson_time)
  do update set
    member_id = excluded.member_id,
    status = excluded.status,
    memo = excluded.memo
  returning * into v_row;

  return jsonb_build_object('ok', true, 'booking', to_jsonb(v_row));
end;
$$;

-- ============================================================
-- 관리자 쓰기 RPC: 예약 취소
-- ============================================================
create or replace function public.admin_delete_booking(
  p_pin text,
  p_lesson_date date,
  p_lesson_time text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.verify_admin_pin(p_pin) then
    return jsonb_build_object('ok', false, 'message', 'PIN 오류');
  end if;

  delete from public.bookings
  where lesson_date = p_lesson_date and lesson_time = p_lesson_time;

  return jsonb_build_object('ok', true);
end;
$$;

-- ============================================================
-- 관리자 쓰기 RPC: 회원 삭제
-- ============================================================
create or replace function public.admin_delete_member(
  p_pin text,
  p_member_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.verify_admin_pin(p_pin) then
    return jsonb_build_object('ok', false, 'message', 'PIN 오류');
  end if;

  delete from public.members where id = p_member_id;
  return jsonb_build_object('ok', true);
end;
$$;

-- ============================================================
-- 관리자 쓰기 RPC: 수강권(결제) 등록/수정/삭제 (사진 첨부 포함)
-- ============================================================
create or replace function public.admin_add_pass(
  p_pin text,
  p_member_id uuid,
  p_total_sessions integer,
  p_amount integer,
  p_method text,
  p_paid_at date,
  p_memo text default '',
  p_photo text default '',
  p_expires_at date default null,
  p_extended_until date default null,
  p_pause_note text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_row public.passes;
begin
  if not public.verify_admin_pin(p_pin) then
    return jsonb_build_object('ok', false, 'message', 'PIN 오류');
  end if;

  insert into public.passes (member_id, total_sessions, amount, method, paid_at, expires_at, extended_until, pause_note, memo, photo)
  values (p_member_id, p_total_sessions, p_amount, p_method, p_paid_at, p_expires_at, p_extended_until, coalesce(p_pause_note, ''), coalesce(p_memo, ''), coalesce(p_photo, ''))
  returning * into v_row;

  return jsonb_build_object('ok', true, 'pass', to_jsonb(v_row));
end;
$$;

create or replace function public.admin_delete_pass(
  p_pin text,
  p_pass_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.verify_admin_pin(p_pin) then
    return jsonb_build_object('ok', false, 'message', 'PIN 오류');
  end if;

  delete from public.passes where id = p_pass_id;
  return jsonb_build_object('ok', true);
end;
$$;

grant execute on function public.get_member_portal(text, text) to anon, authenticated;
grant execute on function public.admin_load_all(text) to anon, authenticated;
grant execute on function public.admin_upsert_member(text, text, text, text) to anon, authenticated;
grant execute on function public.admin_delete_member(text, uuid) to anon, authenticated;
grant execute on function public.admin_save_booking(text, uuid, date, text, text, text) to anon, authenticated;
grant execute on function public.admin_delete_booking(text, date, text) to anon, authenticated;
grant execute on function public.admin_add_pass(text, uuid, integer, integer, text, date, text, text, date, date, text) to anon, authenticated;
grant execute on function public.admin_delete_pass(text, uuid) to anon, authenticated;
