"""Pure graph validation. No remote execution in Core 7.0."""
TYPES = {'manual_trigger','alert_trigger','api_trigger','check_port','check_service','check_process','execute_script','condition','create_alert','approval','delay','end'}
TRIGGERS = {'manual_trigger','alert_trigger','api_trigger'}

def validate_graph(graph):
    if not isinstance(graph, dict): raise ValueError('Graph must be an object')
    nodes, edges = graph.get('nodes'), graph.get('edges')
    if not isinstance(nodes,list) or not isinstance(edges,list) or not 1 <= len(nodes) <= 100 or len(edges)>200: raise ValueError('Invalid graph size')
    index={}
    for n in nodes:
        if not isinstance(n,dict) or not isinstance(n.get('id'),str) or not n['id'] or len(n['id'])>100 or n['id'] in index or n.get('type') not in TYPES or not isinstance(n.get('config',{}),dict): raise ValueError('Invalid node')
        index[n['id']]=n['type']
    roots=[k for k,v in index.items() if v in TRIGGERS]
    if len(roots)!=1: raise ValueError('Exactly one trigger required')
    links={k:[] for k in index}; incoming={k:0 for k in index}; seen=set()
    for e in edges:
        if not isinstance(e,dict): raise ValueError('Invalid edge')
        a,b=e.get('source'),e.get('target'); branch=e.get('branch','next')
        if not isinstance(a,str) or not isinstance(b,str) or a not in index or b not in index or a==b or index[a]=='end' or index[b] in TRIGGERS: raise ValueError('Invalid connection')
        if branch not in (('true','false') if index[a]=='condition' else ('next',)) or (a,branch) in seen: raise ValueError('Invalid or duplicate branch')
        seen.add((a,branch)); links[a].append(b); incoming[b]+=1
    for k,t in index.items():
        if len(links[k]) != (0 if t=='end' else 2 if t=='condition' else 1): raise ValueError('Incomplete node connections')
    visited=set(); active=set()
    def visit(k):
        if k in active: raise ValueError('Cycles are not supported')
        if k in visited:return
        active.add(k)
        for b in links[k]:visit(b)
        active.remove(k);visited.add(k)
    visit(roots[0])
    if len(visited)!=len(index):raise ValueError('Unreachable nodes')
    return graph

OUTPUTS={'check_port':{'open':'bool'},'check_service':{'exists':'bool','status':'status'},'check_process':{'found':'bool','count':'int'},'execute_script':{'success':'bool','exit_code':'int','output':'str'},'approval':{'approved':'bool'}}

def validate_parameters(graph):
    nodes={n['id']:n for n in graph['nodes']}
    parents={k:set() for k in nodes}
    for e in graph['edges']:parents[e['target']].add(e['source'])
    from functools import lru_cache
    @lru_cache(None)
    def guaranteed(k):
        return set.intersection(*(guaranteed(p)|{p} for p in parents[k])) if parents[k] else set()
    for k,n in nodes.items():
        c=n.get('config',{}); t=n['type']
        def fail(message):raise ValueError(f'{t} ({k}): {message}')
        def integer(key,lo,hi):
            v=c.get(key)
            if type(v) is not int or not lo<=v<=hi:fail(f'{key} inválido')
        if t=='check_port':
            integer('port',1,65535)
            if 'timeout' in c:integer('timeout',1,300)
        if t in ('check_service','check_process','create_alert','approval'):
            key={'check_service':'service','check_process':'process','create_alert':'title','approval':'reason'}[t]
            if not isinstance(c.get(key),str) or not c[key].strip():fail(f'{key} obrigatório')
        if t=='create_alert' and c.get('severity') not in ('low','medium','high','critical'):fail('severity inválida')
        if t=='delay':integer('seconds',1,86400)
        if t=='execute_script' and not str(c.get('script_id') or '').isdigit():fail('script obrigatório')
        if t=='condition':
            source=c.get('source_node_id'); field=c.get('variable'); op=c.get('operator'); value=c.get('value')
            if not isinstance(source,str) or source not in guaranteed(k):fail('Selecione um nó de origem disponível em todos os caminhos')
            kind=OUTPUTS.get(nodes[source]['type'],{}).get(field) if isinstance(field,str) else None
            if not kind:fail('Variável inválida')
            if op not in ['equals','not_equals']+({'int':['gt','lt'],'str':['contains']}.get(kind,[])):fail('Operador inválido')
            if not {'bool':lambda:type(value) is bool,'int':lambda:type(value) is int,'str':lambda:isinstance(value,str),'status':lambda:value in ('running','stopped','not_found')}[kind]():fail('Valor incompatível')
    return graph
