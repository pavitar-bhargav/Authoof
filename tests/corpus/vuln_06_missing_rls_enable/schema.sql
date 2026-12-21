CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    role TEXT NOT NULL
);

-- authproof.yaml requires RLS on ledger_entries, but it is never enabled here.
CREATE TABLE ledger_entries (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    amount_cents INTEGER NOT NULL
);
