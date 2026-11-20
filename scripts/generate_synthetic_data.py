import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

# RFC 5737 Documentation IP ranges + Private RFC 1918 + Localhost
BENIGN_IPS = [
    f"192.0.2.{i}" for i in range(10, 60)
] + [
    f"10.10.4.{i}" for i in range(2, 40)
] + ["127.0.0.1"]

ATTACKER_IPS = {
    "brute_force": "198.51.100.45",
    "password_spray": "203.0.113.88",
    "botnet": ["192.0.2.191", "192.0.2.192", "198.51.100.201", "203.0.113.99"],
    "off_hours": "198.51.100.77"
}

STUDENT_USERS = [
    "alex.turner", "emily.watson", "marcus.chen", "sophia.rodriguez", "liam.smith",
    "olivia.taylor", "noah.johnson", "emma.brown", "james.wilson", "isabella.martinez",
    "lucas.anderson", "mia.thomas", "benjamin.white", "charlotte.harris", "henry.clark",
    "amelia.lewis", "daniel.walker", "harper.hall", "matthew.young", "evelyn.allen"
]

TARGETED_USERS = ["admin_portal", "registrar_office", "prof.morrison", "sarah.jenkins"]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1"
]

SCRIPT_UA = "Python-urllib/3.10 (Automated Tooling; Scripted)"

def generate_comprehensive_dataset():
    records = []
    base_time = datetime(2026, 11, 20, 8, 0, 0)

    # 1. Benign student logins throughout the day (8:00 AM to 10:00 PM)
    current_time = base_time
    for _ in range(320):
        current_time += timedelta(seconds=random.randint(45, 180))
        # Ensure we stay within daytime/evening
        if current_time.hour >= 22:
            current_time = current_time.replace(hour=8, minute=15) + timedelta(days=1)
        
        user = random.choice(STUDENT_USERS)
        ip = random.choice(BENIGN_IPS)
        ua = random.choice(USER_AGENTS)
        records.append({
            "timestamp": current_time.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": ip,
            "username": user,
            "status": "SUCCESS",
            "user_agent": ua,
            "failure_reason": ""
        })

    # 2. Benign User Mistakes (Typos resolved by success)
    typo_time = base_time + timedelta(hours=2, minutes=15)
    for user in ["emily.watson", "marcus.chen", "sophia.rodriguez", "alex.turner", "liam.smith"]:
        typo_time += timedelta(minutes=45)
        ip = random.choice(BENIGN_IPS)
        ua = USER_AGENTS[0]
        # 1-3 failures
        fail_count = random.randint(1, 3)
        for f in range(fail_count):
            typo_time += timedelta(seconds=random.randint(6, 25))
            records.append({
                "timestamp": typo_time.strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": ip,
                "username": user,
                "status": "FAILURE",
                "user_agent": ua,
                "failure_reason": "Invalid credentials: password mismatch"
            })
        # Followed by success
        typo_time += timedelta(seconds=random.randint(10, 30))
        records.append({
            "timestamp": typo_time.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": ip,
            "username": user,
            "status": "SUCCESS",
            "user_agent": ua,
            "failure_reason": ""
        })

    # 3. Targeted Brute Force Attack
    bf_time = base_time + timedelta(hours=4, minutes=10)
    bf_ip = ATTACKER_IPS["brute_force"]
    for i in range(28):
        bf_time += timedelta(seconds=random.randint(2, 6))
        records.append({
            "timestamp": bf_time.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": bf_ip,
            "username": "admin_portal",
            "status": "FAILURE",
            "user_agent": SCRIPT_UA,
            "failure_reason": "Invalid credentials: bad password dictionary candidate"
        })
    # Account lockout on 29th attempt
    bf_time += timedelta(seconds=3)
    records.append({
        "timestamp": bf_time.strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": bf_ip,
        "username": "admin_portal",
        "status": "LOCKED",
        "user_agent": SCRIPT_UA,
        "failure_reason": "Account temporarily locked: threshold exceeded"
    })

    # 4. Horizontal Password Spray Attack
    spray_time = base_time + timedelta(hours=6, minutes=30)
    spray_ip = ATTACKER_IPS["password_spray"]
    for user in STUDENT_USERS[:14]:
        spray_time += timedelta(seconds=random.randint(8, 15))
        records.append({
            "timestamp": spray_time.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": spray_ip,
            "username": user,
            "status": "FAILURE",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",
            "failure_reason": "Authentication failed: invalid password"
        })

    # 5. Distributed Credential Stuffing on sarah.jenkins
    stuff_time = base_time + timedelta(hours=7, minutes=45)
    for bot_ip in ATTACKER_IPS["botnet"]:
        for _ in range(3):
            stuff_time += timedelta(seconds=random.randint(12, 35))
            records.append({
                "timestamp": stuff_time.strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": bot_ip,
                "username": "sarah.jenkins",
                "status": "FAILURE",
                "user_agent": random.choice(USER_AGENTS),
                "failure_reason": "Invalid credentials: breach dump replay candidate failed"
            })

    # 6. Off-Hours Nocturnal Spikes (02:30 AM to 03:15 AM)
    night_time = datetime(2026, 11, 21, 2, 30, 0)
    for _ in range(12):
        night_time += timedelta(seconds=random.randint(90, 240))
        records.append({
            "timestamp": night_time.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": ATTACKER_IPS["off_hours"],
            "username": random.choice(["root", "admin", "test_student", "guest", "registrar"]),
            "status": "FAILURE",
            "user_agent": "curl/7.88.1",
            "failure_reason": "User account does not exist or invalid password"
        })

    # Sort all records chronologically
    records.sort(key=lambda x: datetime.strptime(x["timestamp"], "%Y-%m-%d %H:%M:%S"))

    # Add 2 duplicate records and 2 malformed rows for parser demonstration
    dup_row = dict(records[10])
    records.insert(12, dup_row)

    # Write synthetic_auth_logs.csv
    file_path = DATA_DIR / "synthetic_auth_logs.csv"
    with open(file_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["timestamp", "source_ip", "username", "status", "user_agent", "failure_reason"])
        writer.writeheader()
        writer.writerows(records)

    print(f"Generated comprehensive dataset with {len(records)} records at {file_path}")

def generate_targeted_brute_force_dataset():
    records = []
    t = datetime(2026, 11, 20, 14, 0, 0)
    ip = "198.51.100.45"
    for i in range(40):
        t += timedelta(seconds=random.randint(1, 4))
        records.append({
            "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": ip,
            "username": "admin_portal",
            "status": "FAILURE",
            "user_agent": SCRIPT_UA,
            "failure_reason": "Invalid credentials: wordlist attack"
        })
    # Eventually compromise / or lockout
    t += timedelta(seconds=2)
    records.append({
        "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": ip,
        "username": "admin_portal",
        "status": "LOCKED",
        "user_agent": SCRIPT_UA,
        "failure_reason": "Account locked by defense policy"
    })
    
    file_path = DATA_DIR / "sample_brute_force.csv"
    with open(file_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["timestamp", "source_ip", "username", "status", "user_agent", "failure_reason"])
        writer.writeheader()
        writer.writerows(records)
    print(f"Generated brute-force dataset with {len(records)} records at {file_path}")

def generate_password_spray_dataset():
    records = []
    t = datetime(2026, 11, 20, 10, 0, 0)
    ip = "203.0.113.88"
    for user in STUDENT_USERS:
        t += timedelta(seconds=random.randint(5, 12))
        records.append({
            "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": ip,
            "username": user,
            "status": "FAILURE",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "failure_reason": "Invalid password"
        })
    file_path = DATA_DIR / "sample_password_spray.csv"
    with open(file_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["timestamp", "source_ip", "username", "status", "user_agent", "failure_reason"])
        writer.writeheader()
        writer.writerows(records)
    print(f"Generated password-spray dataset with {len(records)} records at {file_path}")

def generate_user_mistakes_dataset():
    records = []
    t = datetime(2026, 11, 20, 9, 0, 0)
    for user in STUDENT_USERS[:8]:
        ip = random.choice(BENIGN_IPS)
        # 1-2 mistakes then success
        for _ in range(random.randint(1, 2)):
            t += timedelta(seconds=random.randint(10, 20))
            records.append({
                "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": ip,
                "username": user,
                "status": "FAILURE",
                "user_agent": USER_AGENTS[0],
                "failure_reason": "Typo in password"
            })
        t += timedelta(seconds=random.randint(15, 30))
        records.append({
            "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": ip,
            "username": user,
            "status": "SUCCESS",
            "user_agent": USER_AGENTS[0],
            "failure_reason": ""
        })
    file_path = DATA_DIR / "sample_user_mistakes.csv"
    with open(file_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["timestamp", "source_ip", "username", "status", "user_agent", "failure_reason"])
        writer.writeheader()
        writer.writerows(records)
    print(f"Generated user-mistakes dataset with {len(records)} records at {file_path}")

def generate_malformed_edge_dataset():
    raw_content = """timestamp,source_ip,username,status,user_agent,failure_reason
2026-11-20 09:00:00,192.0.2.10,alex.turner,SUCCESS,Mozilla/5.0,
2026-11-20 09:00:15,192.0.2.10,alex.turner,SUCCESS,Mozilla/5.0,
2026-11-20 09:00:15,192.0.2.10,alex.turner,SUCCESS,Mozilla/5.0,
CORRUPT_TIMESTAMP_FORMAT,192.0.2.12,emily.watson,FAILURE,Mozilla/5.0,bad date
2026-11-20 09:05:00,INVALID_IP_ADDRESS_999,marcus.chen,FAILURE,Mozilla/5.0,bad ip
2026-11-20 09:06:00,192.0.2.15,,FAILURE,Mozilla/5.0,missing user
2026-11-20 09:07:00,192.0.2.16,sophia.rodriguez,UNKNOWN_STATUS,Mozilla/5.0,invalid status
SHORT_ROW_MISSING_COLUMNS
2026-11-20 09:10:00,198.51.100.45,admin_portal,FAILURE,curl/7.88,wordlist 1
2026-11-20 09:10:02,198.51.100.45,admin_portal,FAILURE,curl/7.88,wordlist 2
2026-11-20 09:10:04,198.51.100.45,admin_portal,FAILURE,curl/7.88,wordlist 3
2026-11-20 09:10:06,198.51.100.45,admin_portal,FAILURE,curl/7.88,wordlist 4
2026-11-20 09:10:08,198.51.100.45,admin_portal,FAILURE,curl/7.88,wordlist 5
2026-11-20 09:10:10,198.51.100.45,admin_portal,FAILURE,curl/7.88,wordlist 6
"""
    file_path = DATA_DIR / "sample_malformed_edge.csv"
    with open(file_path, "w", encoding="utf-8") as f:
        f.write(raw_content)
    print(f"Generated malformed edge dataset at {file_path}")

if __name__ == "__main__":
    generate_comprehensive_dataset()
    generate_targeted_brute_force_dataset()
    generate_password_spray_dataset()
    generate_user_mistakes_dataset()
    generate_malformed_edge_dataset()
