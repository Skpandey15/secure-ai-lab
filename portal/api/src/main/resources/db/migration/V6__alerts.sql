-- D7: the application says what happened, but not when: the database stamps the time itself
revoke insert on audit_log from app;
grant insert (actor, action, detail) on audit_log to app;

-- What deserves a person's attention in the last five minutes
create view alerts as
    select 'REPEATED_REFUSALS' as kind, actor from audit_log
    where action in ('ACCESS_DENIED', 'REFUSED', 'AI_REFUSED', 'LOGIN_FAILED') and at > now() - interval '5 minutes'
    group by actor having count(*) >= 5
union all
    select 'REFUND_BURST', '*' from audit_log
    where action = 'REFUND_REQUESTED' and at > now() - interval '5 minutes'
    having count(*) >= 5
union all
    select 'HEAVY_ASSISTANT_USE', actor from audit_log
    where action = 'AI_QUESTION' and at > now() - interval '5 minutes'
    group by actor having count(*) >= 8;

-- Only the separate monitor can read; the application still cannot
grant select on audit_log, alerts to auditor;
