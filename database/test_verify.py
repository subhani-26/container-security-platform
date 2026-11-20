import sys, os
os.chdir(r"c:\Users\subhani\Desktop\major project\container-security-platform")
sys.path.insert(0, os.getcwd())
from database.models import Base, Scan, Container, KubernetesResource, Finding, Vulnerability, RiskAssessment, Remediation
from database.connection import get_db, init_db, SessionLocal, engine
print("All imports OK")
print("Tables:", list(Base.metadata.tables.keys()))
print("Scan PK type:", type(Scan.__table__.c.id.type).__name__)
print("Container FK:", Container.__table__.c.scan_id.foreign_keys)
# Test init_db creates tables
init_db()
print("init_db() succeeded - tables created")
# Verify the db file was created
if os.path.exists("container_security.db"):
    print("container_security.db created successfully")
    os.remove("container_security.db")
    print("Cleaned up test db")
