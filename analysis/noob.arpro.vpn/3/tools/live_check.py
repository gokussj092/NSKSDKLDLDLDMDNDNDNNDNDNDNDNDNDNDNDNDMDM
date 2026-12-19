import sys,urllib.request,urllib.error
class NoRedir(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**k): return None
op=urllib.request.build_opener(NoRedir())
req=urllib.request.Request(sys.argv[1],headers={'User-Agent':'Dalvik/2.1.0'})
try:
 with op.open(req,timeout=25) as r: print(r.status,len(r.read()),r.headers.get('Content-Type'))
except urllib.error.HTTPError as e: print(e.code,len(e.read()),e.headers.get('Location'))
