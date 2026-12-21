CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE documents (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    owner_id INTEGER NOT NULL,
    title TEXT NOT NULL
);

ALTER TABLE documents ENABLE ROW LEVEL SECURITY;

CREATE POLICY documents_tenant_isolation ON documents
    USING (org_id = current_setting('app.org_id')::int)
    WITH CHECK (org_id = current_setting('app.org_id')::int);
