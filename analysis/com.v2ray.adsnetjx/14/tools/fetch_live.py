import urllib.request, hashlib, http.client
for attempt in range(3):
    req=urllib.request.Request("https://strongteam.co/api/katibanew/",data=b"hash=xsandokUpdatex",headers={"Content-Type":"application/x-www-form-urlencoded","User-Agent":"Go-http-client/1.1","Accept-Encoding":"identity"},method="POST")
    try:
        with urllib.request.urlopen(req,timeout=30) as r:
            print(attempt,r.status,dict(r.headers))
            body=r.read()
    except http.client.IncompleteRead as e:
        body=e.partial; print(attempt,"incomplete",len(body))
    except Exception as e:
        print(attempt,"ERR",type(e).__name__,e); continue
    print(attempt,len(body),hashlib.sha256(body).hexdigest(),body[:60],body[-60:])
    open(f"/home/hatch/workspace/repo-integration/staging-katiba/work/live_body_{attempt}.txt","wb").write(body)
