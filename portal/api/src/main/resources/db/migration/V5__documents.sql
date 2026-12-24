-- the vector extension is created by the database administrator when the volume is first made
create table documents (
    id      int generated always as identity primary key,
    owner   text not null,
    shared  boolean not null default false,
    name    text not null,
    created timestamptz not null default now()
);
create table chunks (
    id          int generated always as identity primary key,
    document_id int not null references documents (id) on delete cascade,
    content     text not null,
    embedding   vector(768) not null
);
grant select, insert on documents, chunks to app;

alter table documents enable row level security;
alter table documents force row level security;
alter table chunks enable row level security;
alter table chunks force row level security;

-- AI7: you can only find your own documents and the shared ones
create policy see_documents on documents for select to app
    using (owner = current_setting('app.user', true) or shared);
-- AI8: only support can publish something that everyone will read
create policy add_documents on documents for insert to app
    with check (owner = current_setting('app.user', true) and (not shared or current_setting('app.role', true) = 'SUPPORT'));
create policy see_chunks on chunks for select to app
    using (exists (select 1 from documents d where d.id = document_id));
create policy add_chunks on chunks for insert to app
    with check (exists (select 1 from documents d where d.id = document_id and d.owner = current_setting('app.user', true)));
