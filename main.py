from database.database import DatabaseManager
from detection.rule_engine import RuleEngine
from detection.rule_loader import RuleLoader
from detection.detection_engine import DetectionEngine
from detection.correlation_engine import CorrelationEngine

# -----------------------------------------
# Detection Components
# -----------------------------------------

rule_engine = RuleEngine()

rule_loader = RuleLoader(rule_engine)

rule_loader.load_rules()

detection_engine = DetectionEngine()

correlation_engine = CorrelationEngine()

print("CyberShield Detection System Initialized.")

db = DatabaseManager()

db.create_tables()

db.close()

print("CyberShield database is ready.")