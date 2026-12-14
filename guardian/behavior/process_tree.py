import psutil

class ProcessTree:
    def snapshot(self):
        rows={}
        for p in psutil.process_iter(["pid","ppid","name","exe","cmdline","username","create_time"]):
            try:
                i=p.info; rows[i["pid"]]=i
            except (psutil.NoSuchProcess,psutil.AccessDenied): pass
        return rows
    def lineage(self,pid,rows=None,max_depth=12):
        rows=rows or self.snapshot(); out=[]; seen=set(); cur=pid
        for _ in range(max_depth):
            if not cur or cur in seen or cur not in rows: break
            seen.add(cur); item=rows[cur]; out.append(item); cur=item.get("ppid")
        return out
    def key(self,pid,rows=None):
        chain=self.lineage(pid,rows); return ">".join(str(x.get("name") or "?") for x in reversed(chain))
