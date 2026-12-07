from alembic import op
revision='0036_soar_core'
down_revision='0035_campaign_baseline'
branch_labels=None
depends_on=None

def upgrade():
    op.execute('''CREATE TABLE soar_workflows (id BIGSERIAL PRIMARY KEY, name VARCHAR(160) NOT NULL, created_by TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
    CREATE TABLE soar_workflow_versions (id BIGSERIAL PRIMARY KEY, workflow_id BIGINT NOT NULL REFERENCES soar_workflows(id), version INTEGER NOT NULL, graph JSONB NOT NULL, created_by TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(workflow_id,version));
    CREATE TABLE soar_executions (id BIGSERIAL PRIMARY KEY, version_id BIGINT NOT NULL REFERENCES soar_workflow_versions(id), target_id INTEGER REFERENCES targets(id) ON DELETE SET NULL, status TEXT NOT NULL CHECK(status IN ('queued','running','waiting_approval','success','failed','cancelled','timeout')), requested_by TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), finished_at TIMESTAMPTZ);
    CREATE TABLE soar_execution_steps (id BIGSERIAL PRIMARY KEY, execution_id BIGINT NOT NULL REFERENCES soar_executions(id), node_id TEXT NOT NULL, status TEXT NOT NULL, result JSONB, UNIQUE(execution_id,node_id));''')

def downgrade():
    for table in ('soar_execution_steps','soar_executions','soar_workflow_versions','soar_workflows'):op.execute('DROP TABLE '+table)
