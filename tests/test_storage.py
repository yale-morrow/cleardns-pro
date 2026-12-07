from cleardns.storage import Store


def test_tokens_hashed_and_revocation(tmp_path):
    s=Store(tmp_path/'state.sqlite3')
    secret='t'*38
    device=s.create_client('iPhone',secret)
    assert secret not in (tmp_path/'state.sqlite3').read_bytes().decode('latin-1')
    assert s.authenticate_client(secret)['id'] == device['id']
    assert s.authenticate_client('wrong') is None
    assert s.revoke_client(device['id'])
    assert s.authenticate_client(secret) is None


def test_settings_rules_and_private_history(tmp_path):
    s=Store(tmp_path/'state.sqlite3')
    c=s.create_client('device')
    assert not s.get_setting('query_logs')
    s.add_rule('allow','EXAMPLE.com.')
    s.add_rule('deny','ads.example.com')
    assert s.rules()=={'allow':['example.com'],'deny':['ads.example.com']}
    s.record(c['id'],'example.com','blocked')
    assert s.history()==[]
    s.update_settings({'query_logs':True})
    s.record(c['id'],'ad.example.com','blocked')
    assert len(s.history())==1
    s.update_settings({'query_logs':False})
    s.clear_history()
    assert not s.history()
    assert s.stats()['totals']['blocked']==2
