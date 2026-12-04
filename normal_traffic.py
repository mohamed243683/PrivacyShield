import time
import random
import requests
import config
from db import CUSTOMERS

# 12 normal customers, each on their own IP, sometimes with a typo first.
# the detector should not raise anything for this.

for i, (username, name, password) in enumerate(CUSTOMERS[1:13]):  # skip ahmed, he's the victim
    s = requests.Session()
    s.headers["X-Forwarded-For"] = f"192.168.1.{10 + i}"

    if random.random() < 0.3:
        for typo in range(random.randint(1, 2)):
            s.post(config.URL + "/login", data={"username": username, "password": password + "x"})
            print(f"{username}: typo")
            time.sleep(random.uniform(1, 2))

    s.post(config.URL + "/login", data={"username": username, "password": password})
    s.get(config.URL + "/account")
    s.get(config.URL + "/logout")
    print(f"{username}: logged in and checked account")
    time.sleep(random.uniform(1, 3))
