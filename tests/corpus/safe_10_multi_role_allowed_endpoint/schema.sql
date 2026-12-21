CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE billing_reports (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    period TEXT NOT NULL,
    total_cents INTEGER NOT NULL
);
