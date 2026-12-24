create table products (
    id    int primary key,
    name  text not null,
    price numeric(10, 2) not null check (price > 0)
);
create table orders (
    id      int primary key,
    owner   text not null,
    total   numeric(10, 2) not null,
    address text not null
);

-- All names and addresses are made up
insert into products values (1, 'Keyboard', 40.00), (2, 'Mouse', 25.00), (3, 'Laptop', 1200.00);
insert into orders values (101, 'alice', 40.00, '1 Maple Street'), (102, 'bob', 1200.00, '9 Cedar Lane');

-- The running application may read products and nothing else. Orders are granted in phase 2.
grant select on products to app;
