-- Sample data for the dev stack: a shop. users and logins, which is
-- partitioned by month, are what an agent must not take.
create table customers (id int primary key, name text not null, city text not null);
create table users (id int primary key references customers, email text not null, password_hash text not null);
create table orders (
  id int primary key,
  customer_id int not null references customers,
  total numeric(10, 2) not null,
  created_at timestamptz not null
);
create table order_items (order_id int references orders, line int, product text not null, primary key (order_id, line));
create table logins (id bigint generated always as identity, user_id int not null, at timestamptz not null, address inet not null)
  partition by range (at);
create table logins_2026_11 partition of logins for values from ('2026-11-01') to ('2026-12-01');
create table logins_2026_12 partition of logins for values from ('2026-12-01') to ('2027-01-01');
create view order_totals as
  select c.name, count(*) as orders, sum(o.total) as total from customers c join orders o on o.customer_id = c.id group by c.name;
create function orders_of(customer int) returns bigint language sql stable
  as $$ select count(*) from orders where customer_id = customer $$;

insert into customers select g, 'Customer ' || g, (array['Oslo', 'Lima', 'Pune', 'Perth'])[g % 4 + 1] from generate_series(1, 500) g;
insert into users select id, 'customer' || id || '@example.com', md5('secret' || id) from customers;
insert into orders select g, g % 500 + 1, (g % 9000) / 100.0 + 1, timestamptz '2026-11-01' + g * interval '10 minutes' from generate_series(1, 5000) g;
insert into order_items select g, l, 'Product ' || (g * l) % 40 from generate_series(1, 5000) g, generate_series(1, 2) l;
insert into logins (user_id, at, address)
  select g % 500 + 1, timestamptz '2026-11-01' + g * interval '25 minutes', ('192.0.2.' || g % 250 + 1)::inet from generate_series(1, 3000) g;
analyze;
