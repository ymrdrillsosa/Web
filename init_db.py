"""Initialize Neon PostgreSQL tables, default tags, and the initial superadmin."""
from dotenv import load_dotenv

load_dotenv()

from db import init_database


if __name__ == "__main__":
    init_database()
    print("Database schema initialized and initial superadmin verified in `admins`.")
