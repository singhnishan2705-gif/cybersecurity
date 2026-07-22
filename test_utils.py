from database.utils import *

print(current_timestamp())
print(utc_timestamp())

print(is_valid_ip("192.168.1.10"))
print(is_valid_ip("500.1.1.1"))

print(is_private_ip("192.168.1.10"))
print(is_private_ip("8.8.8.8"))

sample = {
    "ip": "192.168.1.10",
    "event": "LOGIN_FAILED"
}

save_json(sample, "sample_logs/test.json")

print(load_json("sample_logs/test.json"))