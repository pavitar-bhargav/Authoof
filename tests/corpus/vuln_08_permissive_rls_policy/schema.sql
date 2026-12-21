CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE projects (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    name TEXT NOT NULL
);

ALTER TABLE projects ENABLE ROW LEVEL SECURITY;

-- USING (true) makes the tenant policy a no-op for every row.
CREATE POLICY projects_allow_all ON projects
    FOR ALL
    USING (true)
    WITH CHECK (true);
