from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "instance" / "investigations.sqlite3"
UPLOAD_DIR = BASE_DIR / "instance" / "evidence"
MAX_CONTENT_LENGTH = 10 * 1024 * 1024
ALLOWED_EXTENSIONS = {".csv", ".json"}
MAX_RECORDS = 20_000
