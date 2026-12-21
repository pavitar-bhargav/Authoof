CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE invoices (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    owner_id INTEGER NOT NULL,
    amount_cents INTEGER NOT NULL,
    status TEXT NOT NULL
);
