"""Normal office activity: a steady background, plus harmless events that look like attacks."""
import threading
import time

import company
from actions import Recorder, get_file, login, own_addresses, rng, run_schedule, ssh, wait_for_servers, web_login, web_page

r = rng("staff")
rec = Recorder("staff")
away = company.compromised_user()
people = {u: v for u, v in company.STAFF.items() if u != away}
wifi = [a for a in company.WIFI if a % 2]


def with_role(*roles):
    return r.choice([u for u, (role, _) in people.items() if role in roles])


def place(user, wifi_chance=0.25):
    return r.choice(wifi) if r.random() < wifi_chance else people[user][1]


def normal(kind, src, users, work, **details):
    return lambda: rec.episode("normal", kind, work, src, users, **details)


def mistyped():
    user = r.choice(list(people))
    src, service, tries = place(user), r.choice(["ssh", "web"]), r.randint(1, 7)
    gaps = [r.uniform(1.5, 7) for _ in range(tries)]

    def work():
        for i, gap in enumerate(gaps):
            login(src, user, company.password(user)[:-1 - i % 3], service)
            time.sleep(gap)
        login(src, user, company.password(user), service)
    return normal("mistyped_password", src, [user], work, tries=tries)


def kiosk():
    """Several people use the shared computer one after another, and some mistype."""
    users = r.sample(list(people), r.randint(3, 6))
    gaps = [r.uniform(2, 8) for _ in users]

    def work():
        for u, gap in zip(users, gaps):
            login(company.KIOSK, u, company.password(u).lower(), "web")
            time.sleep(gap)
            login(company.KIOSK, u, company.password(u), "web")
    return normal("shared_kiosk", company.KIOSK, users, work)


def roaming():
    user, src = r.choice(list(people)), r.choice(wifi)

    def work():
        cookie = web_login(src, user, company.password(user))
        for page in ["/home", "/leave", "/directory"]:
            web_page(src, cookie, page)
            time.sleep(2)
    return normal("wifi_login", src, [user], work)


def inventory():
    user = with_role("admin")
    src = place(user)

    def work():
        for c in ["getent passwd", "getent group sudo", "df -h"]:
            ssh(src, user, company.password(user), c)
            time.sleep(1)
    return normal("admin_inventory", src, [user], work)


def engineer_look():
    user = with_role("engineer")
    src, commands = place(user), r.sample(["id", "who", "ls /home", "cat /etc/passwd", "hostname"], 3)

    def work():
        for c in commands:
            ssh(src, user, company.password(user), c)
            time.sleep(3)
    return normal("engineer_commands", src, [user], work)


def hr_work():
    user = with_role("hr")
    src = place(user)
    pick = [f"/hr/payroll-2026-{i:02d}.csv" for i in r.sample(range(1, 13), r.randint(2, 8))]

    def work():
        for path in ["/hr/"] + pick:
            get_file(src, user, path)
            time.sleep(2.5)
    return normal("hr_work", src, [user], work)


def wrong_folder():
    user = with_role("sales", "engineer", "finance")
    src, times = place(user), r.randint(1, 3)

    def work():
        for _ in range(times):
            get_file(src, user, "/hr/")
            time.sleep(2)
    return normal("wrong_folder", src, [user], work)


def download_all(src, user, shares, count, gap):
    names = [n for s in shares for n in get_file(src, user, s)[1].decode().split()]
    for path in names[:count]:
        get_file(src, user, path)
        time.sleep(gap)


def backup():
    src, user = company.EVERYONE["svc-backup"][1], "svc-backup"
    return normal("backup_job", src, [user],
                  lambda: download_all(src, user, ["/hr/", "/finance/", "/projects/"], 999, 0.1))


def project_sync():
    user = r.choice(list(people))
    src, count, gap = place(user), r.randint(10, 45), r.uniform(0.1, 1.5)
    return normal("project_sync", src, [user], lambda: download_all(src, user, ["/projects/"], count, gap))


def add_user(number):
    user = with_role("admin")
    src, name = place(user), r.choice(["j.tan", "p.osei", "svc-report", "m.silva"]) + str(number)

    def work():
        ssh(src, user, company.password(user), f"sudo useradd -m {name}")
    return normal("admin_adds_user", src, [user], work, created=name)


def background(user, until):
    """Small ordinary actions, all through the run. These are not scored as episodes."""
    b = rng(f"background-{user}")
    role, src = people[user]
    pw, cookie = company.password(user), None
    while time.time() < until:
        time.sleep(b.uniform(4, 20))
        try:
            what = b.random()
            if cookie is None or what < 0.1:
                cookie = web_login(src, user, pw)
            elif what < 0.6:
                web_page(src, cookie, b.choice(["/home", "/leave", "/directory", "/news"]))
            elif what < 0.85 or role not in ("engineer", "admin"):
                get_file(src, user, f"/projects/route-plan-{b.randint(1, 60):02d}.csv")
            else:
                ssh(src, user, pw, b.choice(["hostname", "df -h", "ls", "date"]))
        except OSError as e:
            print("background", user, e)


if __name__ == "__main__":
    jobs = [make() for make, times in (
        (mistyped, 4), (kiosk, 1), (roaming, 2), (inventory, 1), (engineer_look, 1), (hr_work, 2),
        (wrong_folder, 1), (backup, 1), (project_sync, 2)) for _ in range(times)]
    jobs += [add_user(1), add_user(2)]
    own_addresses([p for _, p in people.values()] + [company.KIOSK, company.EVERYONE["svc-backup"][1]] + wifi)
    wait_for_servers()
    end = time.time() + company.DURATION
    threads = [threading.Thread(target=background, args=(u, end)) for u in people]
    for t in threads:
        t.start()
    threads += run_schedule(jobs, r, company.DURATION - 60)
    for t in threads:
        t.join()
    print("staff finished")
