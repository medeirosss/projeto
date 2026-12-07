from alembic import op
revision='0037_soar_archive'
down_revision='0036_soar_core'
branch_labels=None
depends_on=None

def upgrade():
    op.execute('ALTER TABLE soar_workflows ADD COLUMN archived_at TIMESTAMPTZ, ADD COLUMN archived_by TEXT')

def downgrade():
    op.execute('ALTER TABLE soar_workflows DROP COLUMN archived_at, DROP COLUMN archived_by')
