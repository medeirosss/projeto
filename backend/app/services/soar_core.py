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
