CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE audit_events (
    id SERIAL PRIMARY KEY,
    actor_id INTEGER NOT NULL,
    action TEXT NOT NULL
);
