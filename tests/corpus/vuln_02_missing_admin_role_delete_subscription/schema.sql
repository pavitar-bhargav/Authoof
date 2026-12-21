CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE subscriptions (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    plan TEXT NOT NULL,
    status TEXT NOT NULL
);
