# Reproduce

1. `GET https://arthur-vpn-admin.onrender.com/v1/free` -> items.
2. `POST .../v1/free/connect` JSON `{"id": <item id>}` -> label+tunnel.
3. Feed `{"items":[{id,label,tunnel}]}` to the decoder; all tunnel
   fields must be present in clear, host/user/password non-empty.
