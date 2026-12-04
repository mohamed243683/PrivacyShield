import sys
import requests
from datetime import datetime
import config

# insider scenario: samir works at the bank, logs in with his real password
# and exports every customer's data at 2am. R1-R3 can't see this because
# he isn't guessing anything.
# python insider.py        export at 02:14 (night)
# python insider.py --day  same export at 11:00 (work hours, no alert)

hour = "11:00:00" if "--day" in sys.argv else "02:14:00"

s = requests.Session()
s.headers["X-Forwarded-For"] = "10.10.0.5"  # inside the bank network
s.headers["X-Fake-Time"] = datetime.now().strftime("%Y-%m-%d") + "T" + hour

s.post(config.URL + "/login", data={"username": "samir", "password": "samir_staff1"})
r = s.get(config.URL + "/staff/export")

if r.status_code == 200:
    open("stolen_all_customers.csv", "w").write(r.text)
    print(f"samir exported {len(r.text.splitlines()) - 1} customers at {hour[:5]} -> stolen_all_customers.csv")
else:
    print(f"Export refused ({r.status_code}), samir's account is locked")
