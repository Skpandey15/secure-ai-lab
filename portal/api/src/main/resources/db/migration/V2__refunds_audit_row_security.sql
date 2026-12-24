create table refunds (
    id         int generated always as identity primary key,
    order_id   int not null references orders (id),
    owner      text not null,
    amount     numeric(10, 2) not null check (amount > 0),
    status     text not null default 'PENDING' check (status in ('PENDING', 'APPROVED', 'REJECTED')),
    decided_by text
);
-- A10: at most one open or approved refund per order, however many requests arrive together
create unique index one_refund_per_order on refunds (order_id) where status <> 'REJECTED';

create table audit_log (
    id     bigint generated always as identity primary key,
    at     timestamptz not null default now(),
    actor  text not null,
    action text not null,
    detail text not null
);

grant select on orders to app;
grant select, insert on refunds to app;
grant update (status, decided_by) on refunds to app;
grant insert on audit_log to app; -- D7: it can add entries but never read, change or delete them

-- D3: the database itself filters rows by the user the API names for the current transaction
alter table orders enable row level security;
alter table orders force row level security;
alter table refunds enable row level security;
alter table refunds force row level security;

create policy own_orders on orders for select to app
    using (owner = current_setting('app.user', true) or current_setting('app.role', true) = 'SUPPORT');
create policy see_refunds on refunds for select to app
    using (owner = current_setting('app.user', true) or current_setting('app.role', true) = 'SUPPORT');
-- A customer may only ask for a pending refund on their own order, up to its total
create policy request_refund on refunds for insert to app
    with check (owner = current_setting('app.user', true) and status = 'PENDING' and decided_by is null
        and exists (select 1 from orders o where o.id = order_id and o.owner = refunds.owner and amount <= o.total));
create policy decide_refund on refunds for update to app
    using (current_setting('app.role', true) = 'SUPPORT' and owner <> current_setting('app.user', true))
    with check (status in ('APPROVED', 'REJECTED') and decided_by = current_setting('app.user', true));
