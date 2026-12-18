# Results and limits (2026-12-18)

REPETITION/revalidation, complete for the integrated routes; no new
card, no count changes. Live (legitimate app endpoints only):

- GET public SSH list: HTTP 200, 1,300 B, sha256 `e61b5018…39dd`,
  status 200, **6 servers / 0 networks, 0 sealed fields** (was 7 in
  the prior expediente; DE 1/2, ID 1, SG 1, TR 1, US 1).
- POST generate, official-app shape (`tnl-ot`+6 / 12 alnum):
  200, **6/6 `result:{status:"created"}`**, username echoed,
  no password/expiry in response.
- POST generate, broker shape (`spdecode-`+6 / `spdecode-`+6):
  200, **6/6 created** — variant B still works.
- POST generate repeat (existing username, same and different
  password): 200, `requests[].result={error:"internal_error"}` ×6.
  Integrated merge would have served an unregistered password;
  staging guard marks `credentialsMissing` instead.
- GET ?username= exists: `{status:200,user:{username,unlimitedEnd,
  bandwidth:10}}`; unknown: `{status:404,msg:"User not found"}`
  (HTTP 200).
- GET public v2nodes list: 200, 16,836 B, legacy framing opens to
  **25 servers (11 vmess / 10 ss / 4 vless)**, all fields plain.
  Not mixed into the SSH card (unchanged decision).

Tests: staging synthetic 3/3; repo `tests/test_opentunnel.py`
12/14 in this VM (2 need a JRE for the independent oracle, absent
here — not a code failure); patched module `node --check` ok.
Missing: real `.tnl` phone sample; Pedro's call on lifting the
card's maintenance state (server control, no code change).
No push, no CAT bump, no deploy from this staging.
