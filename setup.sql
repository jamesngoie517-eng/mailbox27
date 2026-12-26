-- Run once in Supabase > SQL Editor.
create extension if not exists pgcrypto with schema extensions;
create table public.boxes(slug text primary key, name text not null, code_hash text not null);
create table public.letters(id bigint generated always as identity primary key,
  slug text not null references public.boxes on delete cascade, sender text, message text not null,
  color text not null, theme text not null, photo text, created_at timestamptz not null default now());
-- No direct access: everything goes through the functions below.
alter table public.boxes enable row level security;
alter table public.letters enable row level security;
revoke all on public.boxes, public.letters from anon, authenticated;

create function public.create_box(p_name text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare
  letters constant text := 'ABCDEFGHJKLMNPQRSTUVWXYZ'; -- no I or O: they look like 1 and 0
  chars constant text := '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'; -- 32 characters, so % 32 is unbiased
  b bytea; s text; c text := '';
begin
  if coalesce(trim(p_name),'') = '' then raise exception 'Enter your name'; end if;
  -- Access code (secret), e.g. 72M2-Q523. Hashed without the dash.
  b := gen_random_bytes(8);
  for i in 0..7 loop c := c || substr(chars, get_byte(b,i) % 32 + 1, 1); end loop;
  -- Mail code (public), e.g. 123MQ. Try again if it is already taken.
  for attempt in 1..50 loop
    b := gen_random_bytes(5); s := '';
    for i in 0..2 loop s := s || (get_byte(b,i) % 10)::text; end loop;
    for i in 3..4 loop s := s || substr(letters, get_byte(b,i) % 24 + 1, 1); end loop;
    insert into boxes values (s, left(trim(p_name),50), encode(sha256(convert_to(c,'UTF8')),'hex')) on conflict (slug) do nothing;
    if found then return json_build_object('slug',s,'code',left(c,4)||'-'||right(c,4)); end if;
  end loop;
  raise exception 'Could not create a mailbox. Please try again.';
end $$;

create function public.get_box(p_slug text) returns json
language sql security definer set search_path = public as $$
  select json_build_object('name',b.name,'envelopes',coalesce(
    (select json_agg(json_build_object('color',l.color,'theme',l.theme) order by l.id) from letters l where l.slug=b.slug),'[]'::json))
  from boxes b where b.slug=upper(p_slug);
$$;

create function public.send_letter(p_slug text,p_from text,p_message text,p_color text,p_theme text,p_photo text)
returns void language plpgsql security definer set search_path = public as $$
declare s text := upper(p_slug);
begin
  if now() >= timestamptz '2027-01-01 00:00:00+02' then raise exception 'This mailbox no longer accepts letters'; end if;
  perform 1 from boxes where slug=s for update;
  if not found then raise exception 'Mailbox not found'; end if;
  if coalesce(trim(p_message),'') = '' or length(p_message)>2400 or length(p_from)>70 then raise exception 'Check your message and name'; end if;
  if p_color !~ '^#[0-9a-fA-F]{6}$' or p_theme not in ('classic','wood','festive') then raise exception 'Invalid envelope'; end if;
  if p_photo is not null and (length(p_photo)>500000 or p_photo not like 'data:image/jpeg;base64,%') then raise exception 'Photo is too large'; end if;
  if (select count(*) from letters where slug=s)>=100 then raise exception 'This mailbox is full'; end if;
  if (select count(*) from letters where slug=s and created_at>now()-interval '1 minute')>=5 then raise exception 'Too many letters. Try again in a minute.'; end if;
  insert into letters(slug,sender,message,color,theme,photo) values (s,nullif(trim(p_from),''),trim(p_message),p_color,p_theme,p_photo);
end $$;

create function public.open_box(p_slug text,p_code text) returns json
language plpgsql security definer set search_path = public as $$
begin
  if not exists(select 1 from boxes where slug=upper(p_slug)
    and code_hash=encode(sha256(convert_to(upper(regexp_replace(p_code,'[^0-9A-Za-z]','','g')),'UTF8')),'hex')) then raise exception 'Wrong access code'; end if;
  -- Midnight in Lubumbashi (UTC+2)
  if now() < timestamptz '2027-01-01 00:00:00+02' then return json_build_object('sealed',true); end if;
  return json_build_object('sealed',false,'letters',coalesce(
    (select json_agg(json_build_object('sender',sender,'message',message,'color',color,'theme',theme,'photo',photo) order by id) from letters where slug=upper(p_slug)),'[]'::json));
end $$;

grant execute on function public.create_box(text), public.get_box(text),
  public.send_letter(text,text,text,text,text,text), public.open_box(text,text) to anon, authenticated;
