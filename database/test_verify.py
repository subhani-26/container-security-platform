import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(PROJECT_ROOT)
sys.path.insert(0, PROJECT_ROOT)

from database.connection import SessionLocal, engine, get_db, init_db  # noqa: E402
from database.models import (  # noqa: E402
    Base,
    Container,
    Finding,
    KubernetesResource,
    Remediation,
    RiskAssessment,
    Scan,
    Vulnerability,
)


def test_database_models_and_init(tmp_path, monkeypatch):
    """Verify ORM tables can be created in a temporary SQLite database."""
    from sqlalchemy import create_engine

    db_file = tmp_path / "test_container_security.db"
    test_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=test_engine)
    assert db_file.exists()
    expected = {
        "scans",
        "containers",
        "kubernetes_resources",
        "findings",
        "vulnerabilities",
        "risk_assessments",
        "remediations",
    }
    assert expected.issubset(set(Base.metadata.tables.keys()))
    assert str(Scan.__table__.c.id.type).startswith("VARCHAR")
    test_engine.dispose()


if __name__ == "__main__":
    print("All imports OK")
    print("Tables:", list(Base.metadata.tables.keys()))
    print("Scan PK type:", type(Scan.__table__.c.id.type).__name__)
    print("Container FK:", Container.__table__.c.scan_id.foreign_keys)
    init_db()
    print("init_db() succeeded - tables created")
    if os.path.exists("container_security.db"):
        print("container_security.db created successfully")
        os.remove("container_security.db")
        print("Cleaned up test db")
