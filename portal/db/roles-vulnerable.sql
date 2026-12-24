-- DELIBERATELY WEAK. The migration grants to "app", so the role has to exist.
create role app login password 'app';
create role auditor;
create extension vector;
