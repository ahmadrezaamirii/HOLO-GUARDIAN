from collections import defaultdict, deque
from time import time

class SequenceDetector:
    """EXPERIMENTAL / not wired into the agent: matching 'process + network' on any PID is too noisy
    (every browser would score). Multi-event correlation lives in guardian/correlation.py.
    Detects suspicious event chains without giving an LLM execution authority."""
    def __init__(self, window_seconds=120):
        self.window=window_seconds; self.by_pid=defaultdict(deque)
    def observe(self,event):
        d=event.data or {}; pid=d.get("pid")
        if pid is None: return None
        now=time(); q=self.by_pid[pid]; q.append((now,event.event_type,event.summary))
        while q and now-q[0][0]>self.window: q.popleft()
        types={x[1] for x in q}
        score=0; reasons=[]
        if "process_observed" in types and "network_connection" in types:
            score+=20; reasons.append("process+network activity")
        if any(x in types for x in ("file_created","file_modified","file_observed")) and "network_connection" in types:
            score+=20; reasons.append("network+file activity")
        if score and len(types)>=3:
            score+=30; reasons.append("multi-stage behavior")
        return {"score":score,"reasons":reasons,"event_types":sorted(types)} if score else None
