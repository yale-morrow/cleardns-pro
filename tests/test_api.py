import base64
import dns.message
import dns.rcode
import dns.rrset
import httpx
import pytest
from fastapi.testclient import TestClient

from cleardns.app import app, Runtime

SECRET='z'*36
ADMIN='admin-'+'a'*45

@pytest.fixture
def client(monkeypatch,tmp_path):
    monkeypatch.setenv('ADMIN_TOKEN',ADMIN)
    monkeypatch.setenv('DNS_DOMAIN','dns.example.com')
    monkeypatch.setenv('DATA_DIR',str(tmp_path/'data'))
    async def fake_refresh(rt):
        rt.blocked_domains={'doubleclick.net','ads.cname.test'}
        rt.refreshed_at=1234567
    monkeypatch.setattr(Runtime,'refresh',fake_refresh)
    with TestClient(app) as c:
        runtime=app.state.runtime
        runtime.store.create_client('test phone', SECRET)
        yield c


def auth():return {'Authorization':'Bearer '+ADMIN}

def request_wire(name='doubleclick.net'):
    return dns.message.make_query(name,'A').to_wire()

def doh(client,wire, method='POST'):
    if method=='POST':
        return client.post('/dns-query/'+SECRET,content=wire,
                           headers={'Content-Type':'application/dns-message'})
    encoded=base64.urlsafe_b64encode(wire).decode().rstrip('=')
    return client.get('/dns-query/'+SECRET+'?dns='+encoded)


def test_auth_and_static(client):
    assert client.get('/healthz').json()=={'status':'online'}
    assert 'ClearDNS' in client.get('/').text
    assert client.get('/api/status').status_code==401
    assert client.get('/api/status',headers=auth()).status_code==200
    assert client.post('/dns-query/wrong', content=request_wire(),headers={'Content-Type':'application/dns-message'}).status_code==404


@pytest.mark.parametrize('method',['POST','GET'])
def test_blocking_in_both_rfc8484_methods(client,method):
    res=doh(client,request_wire(),method)
    assert res.status_code==200
    assert res.headers['cache-control'] == 'no-store'
    assert dns.message.from_wire(res.content).rcode()==dns.rcode.NXDOMAIN


def test_allow_and_custom_rule(client):
    res=client.post('/api/rules',json={'kind':'allow','domain':'doubleclick.net'},headers=auth())
    assert res.status_code==200
    assert client.get('/api/check?domain=doubleclick.net',headers=auth()).json()['result']=='allowed'
    assert client.request('DELETE','/api/rules',json={'kind':'allow','domain':'doubleclick.net'},headers=auth()).json()['deleted']
    assert client.get('/api/check?domain=doubleclick.net',headers=auth()).json()['result']=='blocked'
    assert client.post('/api/rules',json={'kind':'deny','domain':'https://example.com'},headers=auth()).status_code==422


def test_forwarding_and_anti_cname_cloaking(client):
    rt=app.state.runtime
    class Fake:
        async def post(self,url,content,headers,timeout):
            q=dns.message.from_wire(content)
            reply=dns.message.make_response(q)
            reply.answer.append(dns.rrset.from_text(q.question[0].name,60,'IN','CNAME','ads.cname.test.'))
            return httpx.Response(200,content=reply.to_wire(),request=httpx.Request('POST',url))
    rt.client=Fake()
    response=doh(client,request_wire('firstparty.test'))
    assert dns.message.from_wire(response.content).rcode()==dns.rcode.NXDOMAIN
    # Allowing the CNAME target permits the same upstream response.
    rt.store.add_rule('allow','ads.cname.test')
    response=doh(client,request_wire('firstparty.test'))
    assert dns.message.from_wire(response.content).rcode()==dns.rcode.NOERROR


def test_upstream_mismatch_fails_safely(client):
    rt=app.state.runtime
    class Fake:
        async def post(self,url,content,headers,timeout):
            q=dns.message.from_wire(content)
            answer=dns.message.make_response(q)
            answer.id=(q.id+1)%65536
            return httpx.Response(200,content=answer.to_wire(),request=httpx.Request('POST',url))
    rt.client=Fake()
    resp=doh(client,request_wire('safe.test'))
    assert dns.message.from_wire(resp.content).rcode()==dns.rcode.SERVFAIL


def test_pause_and_logs(client):
    client.patch('/api/settings',headers=auth(),json={'enabled':False,'query_logs':True})
    assert client.get('/api/check?domain=doubleclick.net',headers=auth()).json()['result']=='allowed'
    client.patch('/api/settings',headers=auth(),json={'enabled':True})
    doh(client,request_wire('doubleclick.net'))
    assert len(client.get('/api/history',headers=auth()).json()['rows'])==1
    client.patch('/api/settings',headers=auth(),json={'query_logs':False})
    assert client.get('/api/history',headers=auth()).json()['rows']==[]


def test_client_profile_generation_revocation(client):
    r=client.post('/api/clients',headers=auth(),json={'name':'Second device'})
    assert r.status_code==200
    result=r.json()
    assert result['doh_url'].startswith('https://dns.example.com/dns-query/')
    assert 'PayloadContent' in result['profile_xml']
    assert 'com.apple.declarations' in result['profile_ios27_xml']
    assert client.delete('/api/clients/'+str(result['id']),headers=auth()).json()['deleted']
    assert all(c['id'] != result['id'] for c in client.get('/api/status',headers=auth()).json()['devices'])


def test_invalid_wire(client):
    assert doh(client,b'corrupt').status_code==400
    assert client.post('/dns-query/'+SECRET,content=request_wire(),headers={'Content-Type':'text/plain'}).status_code==415


def test_oversized_doh_post_is_rejected(client):
    response = doh(client, b'x' * 4097)
    assert response.status_code == 413
    assert response.headers['cache-control'] == 'no-store'
