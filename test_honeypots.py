import time

from honeypots.ssh_honeypot import SSHHoneypot
from honeypots.http_honeypot import HTTPHoneypot

ssh = SSHHoneypot()
http = HTTPHoneypot()

ssh.run_background()
http.run_background()

try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    ssh.stop()
    http.stop()
    