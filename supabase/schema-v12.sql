-- Ephor v1.6 — SEAT-LIMIT FIX for the free developer plan.
-- Run AFTER schema-v11.sql. Idempotent.
--
-- Bug: schema-v6 plan_seats() never knew about the `developer` tier, so it fell
-- through to `else null` = UNLIMITED seats — while the pricing page and console
-- advertise 1 seat. A trial expiring to developer would therefore keep unlimited
-- seats. This aligns the database with the product (and with the console + invite
-- API constants, which now list developer:1 too).
create or replace function plan_seats(p text) returns int language sql immutable as $$
  select case p
           when 'developer' then 1
           when 'starter'   then 2   -- legacy
           when 'trial'     then 3
           when 'team'      then 10
           else null                 -- business / enterprise = unlimited
         end;
$$;
