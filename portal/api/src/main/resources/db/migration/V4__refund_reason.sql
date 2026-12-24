-- Free text from customers that support staff read: treat it as hostile (B1)
alter table refunds add column reason text not null default '' check (length(reason) <= 500);
