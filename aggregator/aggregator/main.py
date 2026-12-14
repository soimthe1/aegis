"""ASGI entry point: uvicorn aggregator.main:app"""
from .config import Settings
from .logs import setup_logging
from .web.app import create_app

settings = Settings.load()
setup_logging(settings.cfg.logging.level,
              settings.path(settings.cfg.paths.log_file) if settings.cfg.paths.log_file else None)
app = create_app(settings)
