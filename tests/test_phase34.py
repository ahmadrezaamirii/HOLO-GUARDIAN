from guardian.models import SecurityEvent
from guardian.realtime.bus import EventBus
from guardian.behavior.sequences import SequenceDetector
from guardian.policy.engine import PolicyEngine

def test_event_bus():
    bus=EventBus(); got=[]; bus.subscribe(got.append)
    e=SecurityEvent('x','process_observed',data={'pid':123})
    bus.publish(e)
    assert got == [e]

def test_sequence_detector():
    d=SequenceDetector()
    pid=123
    assert d.observe(SecurityEvent('x','process_observed',data={'pid':pid})) is None
    assert d.observe(SecurityEvent('x','network_connection',data={'pid':pid})) is not None

def test_policy_denies_privileged_action_by_default():
    p=PolicyEngine({'agent':{'mode':'controlled'},'response':{}})
    e=SecurityEvent('x','malware_detection',score=90)
    action,reason=p.authorize(e,'quarantine_file')
    assert action == 'isolate_candidate'
    assert reason == 'quarantine_disabled'
