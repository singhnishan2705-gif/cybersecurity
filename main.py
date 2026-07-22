from database.database import DatabaseManager

db = DatabaseManager()

db.create_tables()

db.close()

print("CyberShield database is ready.")