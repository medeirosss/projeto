import json
from fastapi import APIRouter, Request, HTTPException, Body
from sqlalchemy import text
from app.database.connection import get_db_session
from app.services.soar_core import validate_graph, validate_parameters
from app.repositories.playbooks_repository import list_playbooks
router=APIRouter(prefix='/api/soar',tags=['SOAR Core'])

def actor(request):
    u=request.state.user
    if u.get('role') not in ('admin','operator'):raise HTTPException(403,'Access denied')
    return str(u.get('sub') or u.get('username') or 'unknown')

def rows(result):return [dict(r) for r in result.mappings()]

@router.get('/workflows')
def workflows(request:Request):
    actor(request)
    with get_db_session() as s:return rows(s.execute(text('SELECT w.*,v.version,v.graph FROM soar_workflows w JOIN LATERAL (SELECT version,graph FROM soar_workflow_versions WHERE workflow_id=w.id ORDER BY version DESC LIMIT 1) v ON true WHERE w.archived_at IS NULL ORDER BY w.id DESC LIMIT 200')))

@router.post('/workflows')
def create(request:Request,payload:dict=Body(...)):
    user=actor(request); name=payload.get('name')
    if not isinstance(name,str) or not name.strip() or len(name)>160:raise HTTPException(422,'Invalid name')
    try:graph=validate_parameters(validate_graph(payload.get('graph')))
    except (ValueError,TypeError) as e:raise HTTPException(422,str(e))
    with get_db_session() as s:
        wid=s.execute(text('INSERT INTO soar_workflows(name,created_by) VALUES (:name,:user) RETURNING id'),dict(name=name.strip(),user=user)).scalar_one()
        s.execute(text('INSERT INTO soar_workflow_versions(workflow_id,version,graph,created_by) VALUES (:id,1,CAST(:graph AS jsonb),:user)'),dict(id=wid,graph=json.dumps(graph),user=user))
    return {'id':wid,'version':1}

@router.post('/workflows/{wid}/versions')
def version(wid:int,request:Request,payload:dict=Body(...)):
    user=actor(request)
    try:graph=validate_parameters(validate_graph(payload.get('graph')))
    except (ValueError,TypeError) as e:raise HTTPException(422,str(e))
    with get_db_session() as s:
        if s.execute(text('SELECT id FROM soar_workflows WHERE id=:id AND archived_at IS NULL FOR UPDATE'),{'id':wid}).scalar_one_or_none() is None:raise HTTPException(404,'Workflow not found')
        v=s.execute(text('SELECT coalesce(max(version),0)+1 FROM soar_workflow_versions WHERE workflow_id=:id'),{'id':wid}).scalar_one()
        s.execute(text('INSERT INTO soar_workflow_versions(workflow_id,version,graph,created_by) VALUES (:id,:v,CAST(:graph AS jsonb),:user)'),dict(id=wid,v=v,graph=json.dumps(graph),user=user))
    return {'id':wid,'version':v}

@router.get('/assets')
def assets(request:Request):
    actor(request)
    with get_db_session() as s:return rows(s.execute(text('SELECT id,hostname,host(ip_address) AS ip FROM targets ORDER BY id DESC LIMIT 200')))

@router.get('/scripts')
def scripts(request:Request):
    actor(request);return list_playbooks()

@router.get('/executions')
def executions(request:Request):
    actor(request)
    with get_db_session() as s:return rows(s.execute(text('SELECT * FROM soar_executions ORDER BY id DESC LIMIT 200')))

@router.delete('/workflows/{wid}')
def delete_workflow(wid:int,request:Request):
    user=actor(request)
    if request.state.user.get('role')!='admin':raise HTTPException(403,'Somente administradores podem excluir workflows')
    with get_db_session() as s:
        args={'id':wid,'user':user}
        if s.execute(text('SELECT id FROM soar_workflows WHERE id=:id AND archived_at IS NULL FOR UPDATE'),args).scalar_one_or_none() is None:raise HTTPException(404,'Workflow not found')
        if s.execute(text("SELECT EXISTS(SELECT 1 FROM soar_executions e JOIN soar_workflow_versions v ON v.id=e.version_id WHERE v.workflow_id=:id AND e.status IN ('queued','running','waiting_approval'))"),args).scalar():raise HTTPException(409,'Workflow possui execução ativa')
        s.execute(text('UPDATE soar_workflows SET archived_at=now(), archived_by=:user WHERE id=:id'),args)
    return {'id':wid,'archived':True}
