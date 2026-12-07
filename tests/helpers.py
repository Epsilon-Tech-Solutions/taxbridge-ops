"""Fast isolated seeded test environment factory for unittest suite."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from app.config import Settings
from app.db import backup_database
from app.seed import seed_if_empty

_TEMPLATE_DIR: tempfile.TemporaryDirectory | None = None
_TEMPLATE_DB: Path | None = None
_TEMPLATE_KEY: Path | None = None


def _ensure_template() -> tuple[Path, Path]:
    global _TEMPLATE_DIR, _TEMPLATE_DB, _TEMPLATE_KEY
    if _TEMPLATE_DB and _TEMPLATE_DB.exists() and _TEMPLATE_KEY and _TEMPLATE_KEY.exists():
        return _TEMPLATE_DB, _TEMPLATE_KEY

    _TEMPLATE_DIR = tempfile.TemporaryDirectory()
    root = Path(_TEMPLATE_DIR.name)
    base = Settings.from_env()
    raw_db = root / "seed_raw.db"
    clean_db = root / "seed_clean.db"
    key_path = root / "master.key"
    settings = Settings(
        host="127.0.0.1",
        port=0,
        db_path=raw_db,
        key_path=key_path,
        web_dir=base.web_dir,
        schema_path=base.schema_path,
        master_key_env="",
    )
    seed_if_empty(settings)
    backup_database(raw_db, clean_db)
    _TEMPLATE_DB = clean_db
    _TEMPLATE_KEY = key_path
    return _TEMPLATE_DB, _TEMPLATE_KEY


def create_test_settings(tmp_dir: str, *, enable_worker: bool = False) -> Settings:
    tpl_db, tpl_key = _ensure_template()
    root = Path(tmp_dir)
    db_path = root / "db" / "test.db"
    key_path = root / "keys" / "master.key"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(tpl_db, db_path)
    shutil.copy2(tpl_key, key_path)

    base = Settings.from_env()
    return Settings(
        host="127.0.0.1",
        port=0,
        db_path=db_path,
        key_path=key_path,
        web_dir=base.web_dir,
        schema_path=base.schema_path,
        master_key_env="",
        enable_background_worker=enable_worker,
    )
