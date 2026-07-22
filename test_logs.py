from logs.logger import Logger
from logs.log_parser import LogParser

logger = Logger()

logger.log_ssh(
    "192.168.1.100",
    "root",
    "admin123",
    "FAILED"
)

logger.log_http(
    "192.168.1.101",
    "GET",
    "/admin",
    "Mozilla/5.0",
    "200"
)

parser = LogParser()

print(parser.parse_all())