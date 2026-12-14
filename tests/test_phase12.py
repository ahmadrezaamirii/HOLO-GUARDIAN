import os
from guardian.db import Memory
from guardian.models import SecurityEvent
from guardian.detection import baseline_key, score_event
from guardian.collectors import auth as auth_collector
from guardian.adapters.process import terminate_process


def test_event_deduplication_and_scored_update(tmp_path):
    mem=Memory(str(tmp_path/'db.sqlite'))
    e=SecurityEvent('auth_log','auth_log_line',data={'path':'/tmp/auth.log','line':'Failed password for root from 10.0.0.2'},summary='auth')
    assert mem.add_event(e) is True
    assert mem.add_event(e) is False
    score_event(e,mem,{"baseline_learning":False})
    mem.update_event(e)
    assert mem.recent(1)[0]['score'] >= 30


def test_network_baseline_excludes_ephemeral_local_port():
    e=SecurityEvent('system','network_connection',data={'pid':1,'status':'ESTABLISHED','remote_host':'8.8.8.8','remote_port':443,'local_host':'10.0.0.2','local_port':53122})
    assert baseline_key(e)=='net:8.8.8.8:443:ESTABLISHED'


def test_auth_collector_is_incremental(tmp_path, monkeypatch):
    log=tmp_path/'auth.log'; log.write_text('Failed password for root from 10.0.0.8 port 22 ssh2\n')
    monkeypatch.setattr(auth_collector,'LOG_CANDIDATES',[str(log)])
    monkeypatch.setattr(auth_collector,'os_name',lambda:'linux')   # this test covers the Linux file collector
    mem=Memory(str(tmp_path/'db.sqlite'))
    first=auth_collector.collect_auth_events(mem)
    second=auth_collector.collect_auth_events(mem)
    assert len(first)==1
    assert second==[]
    with log.open('a') as f: f.write('Invalid user admin from 10.0.0.9 port 22\n')
    third=auth_collector.collect_auth_events(mem)
    assert len(third)==1


def test_process_termination_refuses_pid_reuse():
    import psutil
    pid=os.getpid()
    result=terminate_process(pid, expected_create_time=psutil.Process(pid).create_time()+1000)
    assert result['ok'] is False


def test_first_seen_process_is_not_critical(tmp_path):
    mem=Memory(str(tmp_path/'db.sqlite'))
    e=SecurityEvent('system','process_observed',data={'pid':123,'create_time':1.0,'name':'python','exe':'/usr/bin/python'})
    e=score_event(e,mem,{'baseline_learning':True,'baseline_min_observations':20})
    assert e.score < 50
